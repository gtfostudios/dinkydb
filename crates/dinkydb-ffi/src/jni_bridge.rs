//! Android JNI bridge for `com.gtfostudios.dinkydb.DinkyDb`.
//!
//! Enabled via the `jni` Cargo feature. All JNI entrypoints catch Rust panics so nothing unwinds
//! across the JVM native boundary.

#![allow(non_snake_case)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use jni::objects::{JByteArray, JClass, JString};
use jni::sys::{jlong, jstring};
use jni::JNIEnv;
use zeroize::Zeroize;

use crate::{
    checkpoint_handle, clear_last_error, error_json, exec_handle_json, open_encrypted_handle,
    open_handle, panic_message, rekey_handle, set_last_error, DinkyHandle, VERSION_STR,
};

fn make_jstring(env: &JNIEnv<'_>, value: &str) -> jstring {
    match env.new_string(value) {
        Ok(js) => js.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// JNI entrypoint for `DinkyDb.nativeVersion() -> String`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_gtfostudios_dinkydb_DinkyDb_nativeVersion<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
) -> jstring {
    catch_unwind(AssertUnwindSafe(|| make_jstring(&env, VERSION_STR))).unwrap_or(ptr::null_mut())
}

/// JNI entrypoint for `DinkyDb.nativeOpen(path: String, profile: String?) -> Long`.
///
/// Returns an opaque handle encoded as `jlong`, or `0` on failure.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_gtfostudios_dinkydb_DinkyDb_nativeOpen<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
    profile: JString<'local>,
) -> jlong {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if path.is_null() {
            set_last_error("database path is null");
            return 0;
        }
        let path_str: String = match env.get_string(&path) {
            Ok(s) => s.into(),
            Err(e) => {
                set_last_error(format!("invalid path string: {e}"));
                return 0;
            }
        };
        let profile_opt: Option<String> = if profile.is_null() {
            None
        } else {
            match env.get_string(&profile) {
                Ok(s) => Some(s.into()),
                Err(e) => {
                    set_last_error(format!("invalid profile string: {e}"));
                    return 0;
                }
            }
        };
        match open_handle(&path_str, profile_opt.as_deref()) {
            Ok(handle) => Box::into_raw(Box::new(handle)) as usize as jlong,
            Err(msg) => {
                set_last_error(msg);
                0
            }
        }
    }));

    match res {
        Ok(ptr) => ptr,
        Err(payload) => {
            set_last_error(panic_message(payload));
            0
        }
    }
}

fn read_jbyte_array_key32(
    env: &JNIEnv<'_>,
    arr: &JByteArray<'_>,
    label: &str,
) -> Result<[u8; 32], String> {
    if arr.is_null() {
        return Err(format!("{label} byte array is null"));
    }
    let mut bytes = env
        .convert_byte_array(arr)
        .map_err(|e| format!("failed to read {label} bytes: {e}"))?;
    if bytes.len() != 32 {
        let got = bytes.len();
        bytes.zeroize();
        return Err(format!(
            "{label} must be exactly 32 bytes (got {got} bytes)"
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    bytes.zeroize();
    Ok(out)
}

/// JNI entrypoint for `DinkyDb.nativeOpenEncrypted(path: String, key32: ByteArray) -> Long`.
///
/// Returns an opaque handle encoded as `jlong`, or `0` on failure. Zeroizes temporary native key
/// copies before returning.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_gtfostudios_dinkydb_DinkyDb_nativeOpenEncrypted<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    path: JString<'local>,
    key32: JByteArray<'local>,
) -> jlong {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if path.is_null() {
            set_last_error("database path is null");
            return 0;
        }
        let path_str: String = match env.get_string(&path) {
            Ok(s) => s.into(),
            Err(e) => {
                set_last_error(format!("invalid path string: {e}"));
                return 0;
            }
        };
        let mut key_copy = match read_jbyte_array_key32(&env, &key32, "encryption key") {
            Ok(k) => k,
            Err(msg) => {
                set_last_error(msg);
                return 0;
            }
        };
        let open_res = open_encrypted_handle(&path_str, &mut key_copy);
        key_copy.zeroize();
        match open_res {
            Ok(handle) => Box::into_raw(Box::new(handle)) as usize as jlong,
            Err(msg) => {
                set_last_error(msg);
                0
            }
        }
    }));

    match res {
        Ok(ptr) => ptr,
        Err(payload) => {
            set_last_error(panic_message(payload));
            0
        }
    }
}

/// JNI entrypoint for `DinkyDb.nativeRekey(handle: Long, oldKey32: ByteArray, newKey32: ByteArray) -> Long`.
///
/// Returns rekeyed page count (`>= 0`) on success, or `-1` on error.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_gtfostudios_dinkydb_DinkyDb_nativeRekey<'local>(
    env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_ptr: jlong,
    old_key32: JByteArray<'local>,
    new_key32: JByteArray<'local>,
) -> jlong {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if handle_ptr == 0 {
            set_last_error("database handle is null");
            return -1;
        }
        let mut old_key = match read_jbyte_array_key32(&env, &old_key32, "old encryption key") {
            Ok(k) => k,
            Err(msg) => {
                set_last_error(msg);
                return -1;
            }
        };
        let mut new_key = match read_jbyte_array_key32(&env, &new_key32, "new encryption key") {
            Ok(k) => k,
            Err(msg) => {
                old_key.zeroize();
                set_last_error(msg);
                return -1;
            }
        };
        let raw_ptr = handle_ptr as usize as *const DinkyHandle;
        // SAFETY: `handle_ptr` must be a live handle returned by `nativeOpenEncrypted` and not yet closed.
        #[allow(unsafe_code)]
        let handle_ref = unsafe { &*raw_ptr };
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

/// JNI entrypoint for `DinkyDb.nativeExecJson(handle: Long, sql: String) -> String`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_gtfostudios_dinkydb_DinkyDb_nativeExecJson<'local>(
    mut env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_ptr: jlong,
    sql: JString<'local>,
) -> jstring {
    let json = catch_unwind(AssertUnwindSafe(|| {
        if handle_ptr == 0 {
            let msg = "database handle is null";
            set_last_error(msg);
            return error_json(msg);
        }
        if sql.is_null() {
            let msg = "SQL string is null";
            set_last_error(msg);
            return error_json(msg);
        }
        let sql_str: String = match env.get_string(&sql) {
            Ok(s) => s.into(),
            Err(e) => {
                let msg = format!("invalid SQL string: {e}");
                set_last_error(&msg);
                return error_json(&msg);
            }
        };
        let raw_ptr = handle_ptr as usize as *const DinkyHandle;
        // SAFETY: `handle_ptr` must be a live handle returned by `nativeOpen` and not yet closed.
        #[allow(unsafe_code)]
        let handle_ref = unsafe { &*raw_ptr };
        exec_handle_json(handle_ref, &sql_str)
    }))
    .unwrap_or_else(|payload| {
        let msg = panic_message(payload);
        set_last_error(&msg);
        error_json(&msg)
    });

    make_jstring(&env, &json)
}

/// JNI entrypoint for `DinkyDb.nativeCheckpoint(handle: Long) -> Long`.
///
/// Returns flushed pages (`>= 0`) on success, or `-1` on error.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_gtfostudios_dinkydb_DinkyDb_nativeCheckpoint<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_ptr: jlong,
) -> jlong {
    let res = catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if handle_ptr == 0 {
            set_last_error("database handle is null");
            return -1;
        }
        let raw_ptr = handle_ptr as usize as *const DinkyHandle;
        // SAFETY: `handle_ptr` must be a live handle returned by `nativeOpen` and not yet closed.
        #[allow(unsafe_code)]
        let handle_ref = unsafe { &*raw_ptr };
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

/// JNI entrypoint for `DinkyDb.nativeClose(handle: Long)`.
///
/// Passing `0` is a safe no-op.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "system" fn Java_com_gtfostudios_dinkydb_DinkyDb_nativeClose<'local>(
    _env: JNIEnv<'local>,
    _class: JClass<'local>,
    handle_ptr: jlong,
) {
    if handle_ptr == 0 {
        return;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let raw_ptr = handle_ptr as usize as *mut DinkyHandle;
        // SAFETY: Caller guarantees `handle_ptr` came from `nativeOpen` and is closed once.
        #[allow(unsafe_code)]
        unsafe {
            drop(Box::from_raw(raw_ptr));
        }
    }));
    if let Err(payload) = res {
        set_last_error(panic_message(payload));
    }
}
