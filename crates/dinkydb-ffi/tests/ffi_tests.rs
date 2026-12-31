//! End-to-end tests exercising the `dinkydb-ffi` C ABI directly.

use std::ffi::{c_char, CStr, CString};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use dinkydb_ffi::{
    dinky_checkpoint, dinky_close, dinky_exec_json, dinky_exec_params_json, dinky_free_string,
    dinky_last_error, dinky_open, dinky_open_encrypted, dinky_rekey, dinky_version, DinkyHandle,
};
use serde_json::Value;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDb {
    path: PathBuf,
}

impl TempDb {
    fn new(prefix: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("dinkydb_ffi_{prefix}_{pid}_{id}.dinky"));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(wal_path(&path));
        Self { path }
    }

    fn path_cstr(&self) -> CString {
        CString::new(self.path.to_string_lossy().as_bytes()).unwrap()
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(wal_path(&self.path));
    }
}

fn wal_path(db_path: &std::path::Path) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(".wal");
    PathBuf::from(os)
}

unsafe fn read_cstr(ptr: *const c_char) -> String {
    assert!(!ptr.is_null(), "unexpected null C string pointer");
    CStr::from_ptr(ptr).to_string_lossy().into_owned()
}

unsafe fn exec_and_parse(handle: *mut DinkyHandle, sql: &str) -> Value {
    let sql_c = CString::new(sql).unwrap();
    let ptr = dinky_exec_json(handle, sql_c.as_ptr());
    assert!(!ptr.is_null(), "dinky_exec_json returned null");
    let text = read_cstr(ptr);
    dinky_free_string(ptr);
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON '{text}': {e}"))
}

// SAFETY: Caller must pass a live `DinkyHandle` pointer from `dinky_open`.
unsafe fn exec_params_and_parse(handle: *mut DinkyHandle, sql: &str, params: &Value) -> Value {
    let sql_c = CString::new(sql).unwrap();
    let params_c = CString::new(params.to_string()).unwrap();
    let ptr = dinky_exec_params_json(handle, sql_c.as_ptr(), params_c.as_ptr());
    assert!(!ptr.is_null(), "dinky_exec_params_json returned null");
    let text = read_cstr(ptr);
    dinky_free_string(ptr);
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON '{text}': {e}"))
}

#[test]
fn version_matches_crate_version() {
    let ver = unsafe { read_cstr(dinky_version()) };
    assert_eq!(ver, env!("CARGO_PKG_VERSION"));
}

#[test]
fn null_pointer_guards_are_safe() {
    unsafe {
        dinky_close(ptr::null_mut());
        dinky_free_string(ptr::null_mut());

        assert!(dinky_open(ptr::null(), ptr::null()).is_null());
        let err = read_cstr(dinky_last_error());
        assert!(err.contains("null"), "expected null error, got '{err}'");

        assert_eq!(dinky_checkpoint(ptr::null_mut()), -1);
        let err = read_cstr(dinky_last_error());
        assert!(err.contains("null"), "expected null error, got '{err}'");

        let res_ptr = dinky_exec_json(ptr::null_mut(), ptr::null());
        let text = read_cstr(res_ptr);
        dinky_free_string(res_ptr);
        let json: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["ok"], Value::Bool(false));
        assert!(json["error"].as_str().unwrap().contains("null"));
    }
}

#[test]
fn invalid_profile_sets_last_error() {
    let tmp = TempDb::new("bad_profile");
    let path = tmp.path_cstr();
    let bad = CString::new("turbo-warp").unwrap();
    unsafe {
        let h = dinky_open(path.as_ptr(), bad.as_ptr());
        assert!(h.is_null());
        let err = read_cstr(dinky_last_error());
        assert!(
            err.contains("invalid profile") && err.contains("turbo-warp"),
            "unexpected error: '{err}'"
        );
    }
}

#[test]
fn end_to_end_sql_live_view_checkpoint_and_errors() {
    let tmp = TempDb::new("e2e");
    let path = tmp.path_cstr();
    unsafe {
        let h = dinky_open(path.as_ptr(), ptr::null());
        assert!(
            !h.is_null(),
            "dinky_open failed: {}",
            read_cstr(dinky_last_error())
        );
        assert_eq!(read_cstr(dinky_last_error()), "");

        // 1. Create table and insert rows.
        let r = exec_and_parse(
            h,
            "CREATE TABLE orders (id INT PRIMARY KEY, region TEXT NOT NULL, amount INT, paid BOOL, note TEXT)",
        );
        assert_eq!(r["ok"], Value::Bool(true), "create failed: {r}");

        let r = exec_and_parse(
            h,
            "INSERT INTO orders (id, region, amount, paid, note) VALUES \
             (1, 'north', 100, true, 'first'), \
             (2, 'north', 250, false, NULL), \
             (3, 'south', 75, true, 'ok')",
        );
        assert_eq!(r["ok"], Value::Bool(true), "insert failed: {r}");
        assert_eq!(r["rows_affected"], Value::from(3));

        // 2. Query rows and verify typed JSON output.
        let r = exec_and_parse(
            h,
            "SELECT id, region, amount, paid, note FROM orders ORDER BY id",
        );
        assert_eq!(r["ok"], Value::Bool(true), "select failed: {r}");
        assert_eq!(
            r["columns"],
            serde_json::json!(["id", "region", "amount", "paid", "note"])
        );
        let rows = r["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], serde_json::json!([1, "north", 100, true, "first"]));
        assert_eq!(rows[1], serde_json::json!([2, "north", 250, false, null]));
        assert_eq!(rows[2], serde_json::json!([3, "south", 75, true, "ok"]));

        // 3. Create incremental live view and verify delta update on new insert.
        let r = exec_and_parse(
            h,
            "CREATE LIVE VIEW regional_totals AS SELECT region, COUNT(*) AS cnt, SUM(amount) AS total FROM orders GROUP BY region",
        );
        assert_eq!(r["ok"], Value::Bool(true), "create live view failed: {r}");

        let r = exec_and_parse(
            h,
            "INSERT INTO orders (id, region, amount, paid, note) VALUES (4, 'south', 125, true, 'added')",
        );
        assert_eq!(r["ok"], Value::Bool(true), "insert 4 failed: {r}");

        let r = exec_and_parse(
            h,
            "SELECT region, cnt, total FROM regional_totals ORDER BY region",
        );
        assert_eq!(r["ok"], Value::Bool(true), "live view query failed: {r}");
        let lv_rows = r["rows"].as_array().unwrap();
        assert_eq!(lv_rows.len(), 2);
        assert_eq!(lv_rows[0], serde_json::json!(["north", 2, 350]));
        assert_eq!(lv_rows[1], serde_json::json!(["south", 2, 200]));

        // 4. Null SQL pointer returns structured error JSON.
        let null_sql_ptr = dinky_exec_json(h, ptr::null());
        let null_sql_json: Value = serde_json::from_str(&read_cstr(null_sql_ptr)).unwrap();
        dinky_free_string(null_sql_ptr);
        assert_eq!(null_sql_json["ok"], Value::Bool(false));
        assert!(null_sql_json["error"].as_str().unwrap().contains("null"));

        // 5. Invalid SQL returns structured error JSON and updates thread-local last error.
        let r = exec_and_parse(h, "SELECT * FROM does_not_exist");
        assert_eq!(r["ok"], Value::Bool(false));
        let err_msg = r["error"].as_str().unwrap();
        assert!(!err_msg.is_empty());
        assert_eq!(read_cstr(dinky_last_error()), err_msg);

        // 6. Checkpoint flushes cleanly and clears last error.
        let flushed = dinky_checkpoint(h);
        assert!(
            flushed >= 0,
            "checkpoint failed: {}",
            read_cstr(dinky_last_error())
        );
        assert_eq!(read_cstr(dinky_last_error()), "");

        // 7. Successful query clears last error.
        let r = exec_and_parse(h, "EXPLAIN SELECT id FROM orders WHERE id = 1");
        assert_eq!(r["ok"], Value::Bool(true));
        assert!(!r["explain"].as_str().unwrap().is_empty());

        dinky_close(h);
    }
}

#[test]
fn handles_all_named_profiles_and_concurrent_reads() {
    for profile in ["edge-flash", "htap-fast", "strict-acid", "ephemeral-cache"] {
        let tmp = TempDb::new(profile);
        let path = tmp.path_cstr();
        let prof = CString::new(profile).unwrap();
        unsafe {
            let h = dinky_open(path.as_ptr(), prof.as_ptr());
            assert!(!h.is_null(), "open failed for profile {profile}");
            let r = exec_and_parse(h, "CREATE TABLE kv (k INT PRIMARY KEY, v TEXT)");
            assert_eq!(r["ok"], Value::Bool(true));
            let r = exec_and_parse(h, "INSERT INTO kv VALUES (1, 'ok')");
            assert_eq!(r["ok"], Value::Bool(true));

            let addr = Arc::new(h as usize);
            let mut joins = Vec::new();
            for _ in 0..4 {
                let addr_cl = Arc::clone(&addr);
                joins.push(thread::spawn(move || {
                    let ptr = *addr_cl as *mut DinkyHandle;
                    for _ in 0..10 {
                        let res = exec_and_parse(ptr, "SELECT v FROM kv WHERE k = 1");
                        assert_eq!(res["ok"], Value::Bool(true));
                        assert_eq!(res["rows"], serde_json::json!([["ok"]]));
                    }
                }));
            }
            for j in joins {
                j.join().unwrap();
            }

            dinky_close(h);
        }
    }
}

#[test]
fn encrypted_open_and_rekey_roundtrip_and_guards() {
    let tmp = TempDb::new("encrypted_rekey");
    let path = tmp.path_cstr();
    let key_v1 = [0x11u8; 32];
    let key_v2 = [0x22u8; 32];
    let wrong_key = [0x33u8; 32];

    unsafe {
        // 1. Null and bad-length guards fail safely without panicking.
        assert!(dinky_open_encrypted(ptr::null(), key_v1.as_ptr(), 32).is_null());
        assert!(dinky_open_encrypted(path.as_ptr(), ptr::null(), 32).is_null());
        assert!(dinky_open_encrypted(path.as_ptr(), key_v1.as_ptr(), 16).is_null());
        let err = read_cstr(dinky_last_error());
        assert!(err.contains("32 bytes"), "unexpected error: '{err}'");

        assert_eq!(
            dinky_rekey(ptr::null_mut(), key_v1.as_ptr(), 32, key_v2.as_ptr(), 32),
            -1
        );

        // 2. Open encrypted database with key_v1, write confidential rows, checkpoint.
        let h = dinky_open_encrypted(path.as_ptr(), key_v1.as_ptr(), key_v1.len());
        assert!(
            !h.is_null(),
            "dinky_open_encrypted failed: {}",
            read_cstr(dinky_last_error())
        );

        let r = exec_and_parse(
            h,
            "CREATE TABLE vault (id INT PRIMARY KEY, secret TEXT NOT NULL)",
        );
        assert_eq!(r["ok"], Value::Bool(true), "create failed: {r}");
        let r = exec_and_parse(
            h,
            "INSERT INTO vault (id, secret) VALUES (1, 'FFI_CONFIDENTIAL_TOKEN_777'), (2, 'SECOND_SECRET_888')",
        );
        assert_eq!(r["ok"], Value::Bool(true), "insert failed: {r}");
        assert!(dinky_checkpoint(h) >= 0);

        // Raw .dinky file on disk must contain ZERO plaintext secret bytes.
        let raw_disk = std::fs::read(&tmp.path).unwrap();
        assert!(!raw_disk
            .windows(b"FFI_CONFIDENTIAL_TOKEN_777".len())
            .any(|w| w == b"FFI_CONFIDENTIAL_TOKEN_777"));

        // 3. Rekey with wrong old key or wrong key length MUST fail and leave DB intact.
        assert_eq!(
            dinky_rekey(h, wrong_key.as_ptr(), 32, key_v2.as_ptr(), 32),
            -1
        );
        assert!(!read_cstr(dinky_last_error()).is_empty());
        assert_eq!(dinky_rekey(h, key_v1.as_ptr(), 32, key_v2.as_ptr(), 16), -1);

        // Data is still readable on live handle after rejected rekey.
        let r = exec_and_parse(h, "SELECT secret FROM vault WHERE id = 1");
        assert_eq!(r["ok"], Value::Bool(true));
        assert_eq!(
            r["rows"],
            serde_json::json!([["FFI_CONFIDENTIAL_TOKEN_777"]])
        );

        // 4. Valid rekey from key_v1 -> key_v2 succeeds and returns rekeyed page count >= 1.
        let rekeyed_pages = dinky_rekey(h, key_v1.as_ptr(), 32, key_v2.as_ptr(), 32);
        assert!(
            rekeyed_pages >= 1,
            "dinky_rekey failed: {}",
            read_cstr(dinky_last_error())
        );
        dinky_close(h);

        // 5. Reopening with old key_v1 MUST now fail; opening with key_v2 MUST succeed.
        assert!(dinky_open_encrypted(path.as_ptr(), key_v1.as_ptr(), 32).is_null());
        let h2 = dinky_open_encrypted(path.as_ptr(), key_v2.as_ptr(), 32);
        assert!(
            !h2.is_null(),
            "reopen with new key_v2 failed: {}",
            read_cstr(dinky_last_error())
        );
        // Verify rekeyed encrypted DB is writable and queryable under key_v2.
        let r = exec_and_parse(
            h2,
            "CREATE TABLE IF NOT EXISTS vault (id INT PRIMARY KEY, secret TEXT NOT NULL)",
        );
        assert_eq!(r["ok"], Value::Bool(true));
        let r = exec_and_parse(h2, "SELECT id, secret FROM vault ORDER BY id");
        assert_eq!(r["ok"], Value::Bool(true));
        assert_eq!(
            r["rows"],
            serde_json::json!([[1, "FFI_CONFIDENTIAL_TOKEN_777"], [2, "SECOND_SECRET_888"]])
        );
        dinky_close(h2);
    }

    // 6. Plaintext handle rejects dinky_rekey cleanly.
    let plain_tmp = TempDb::new("plain_rekey_reject");
    let plain_path = plain_tmp.path_cstr();
    unsafe {
        let hp = dinky_open(plain_path.as_ptr(), ptr::null());
        assert!(!hp.is_null());
        assert_eq!(
            dinky_rekey(hp, key_v1.as_ptr(), 32, key_v2.as_ptr(), 32),
            -1
        );
        let err = read_cstr(dinky_last_error());
        assert!(
            err.contains("not opened encrypted"),
            "unexpected error: '{err}'"
        );
        dinky_close(hp);
    }
}

#[test]
fn exec_params_typed_values_sqli_safety_and_last_auto_id() {
    let tmp = TempDb::new("exec_params");
    let path = tmp.path_cstr();
    // SAFETY: Exercises C ABI functions with valid NUL-terminated CStrings and a handle owned by this test.
    unsafe {
        let h = dinky_open(path.as_ptr(), ptr::null());
        assert!(
            !h.is_null(),
            "dinky_open failed: {}",
            read_cstr(dinky_last_error())
        );

        let r = exec_and_parse(
            h,
            "CREATE TABLE items (\
                id INTEGER PRIMARY KEY AUTO_INCREMENT, \
                name TEXT NOT NULL, \
                qty INT, \
                price FLOAT, \
                active BOOL, \
                note TEXT, \
                raw_data BLOB\
            )",
        );
        assert_eq!(r["ok"], Value::Bool(true), "create failed: {r}");

        // 1. Insert typed values via positional `?` parameters and verify `affected` + `last_auto_id`.
        let r = exec_params_and_parse(
            h,
            "INSERT INTO items (name, qty, price, active, note, raw_data) VALUES (?, ?, ?, ?, ?, ?)",
            &serde_json::json!(["widget", 42, 19.75, true, null, {"blob_b64": "AQID/w=="}]),
        );
        assert_eq!(r["ok"], Value::Bool(true), "insert 1 failed: {r}");
        assert_eq!(r["affected"], Value::from(1));
        assert_eq!(r["rows_affected"], Value::from(1));
        assert_eq!(r["last_auto_id"], Value::from(1));

        // 2. Insert SQLi payload & quote/backslash characters; must be stored verbatim, never executed.
        let sqli = "O'Reilly'; DROP TABLE items; -- \" \\ \n \t ' OR '1'='1";
        let r = exec_params_and_parse(
            h,
            "INSERT INTO items (name, qty, price, active, note, raw_data) VALUES (?, ?, ?, ?, ?, ?)",
            &serde_json::json!([sqli, -9007199254740991i64, -0.5, false, "second", null]),
        );
        assert_eq!(r["ok"], Value::Bool(true), "insert 2 failed: {r}");
        assert_eq!(r["affected"], Value::from(1));
        assert_eq!(r["last_auto_id"], Value::from(2));

        // 3. SELECT with bound SQLi payload matches only the literal row, not all rows.
        let r = exec_params_and_parse(
            h,
            "SELECT id, name, qty, price, active, note, raw_data FROM items WHERE name = ?",
            &serde_json::json!([sqli]),
        );
        assert_eq!(r["ok"], Value::Bool(true), "select sqli failed: {r}");
        assert_eq!(r["affected"], Value::from(0));
        assert_eq!(r["last_auto_id"], Value::from(0));
        let rows = r["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0],
            serde_json::json!([2, sqli, -9007199254740991i64, -0.5, false, "second", null])
        );

        // 4. Verify blob_b64 + NULL + bool + float round-trip on row 1.
        let r = exec_params_and_parse(
            h,
            "SELECT id, name, qty, price, active, note, raw_data FROM items WHERE id = ?",
            &serde_json::json!([1]),
        );
        assert_eq!(r["ok"], Value::Bool(true), "select 1 failed: {r}");
        assert_eq!(
            r["rows"],
            serde_json::json!([[1, "widget", 42, 19.75, true, null, "010203ff"]])
        );

        // 5. UPDATE with bound parameters reports exact `affected` / `rows_affected`.
        let r = exec_params_and_parse(
            h,
            "UPDATE items SET qty = ?, note = ? WHERE active = ?",
            &serde_json::json!([100, "updated", true]),
        );
        assert_eq!(r["ok"], Value::Bool(true), "update failed: {r}");
        assert_eq!(r["affected"], Value::from(1));
        assert_eq!(r["rows_affected"], Value::from(1));

        // 6. NULL params_json pointer works as empty parameter array.
        let sql_c = CString::new("SELECT COUNT(*) FROM items").unwrap();
        let ptr = dinky_exec_params_json(h, sql_c.as_ptr(), ptr::null());
        let json: Value = serde_json::from_str(&read_cstr(ptr)).unwrap();
        dinky_free_string(ptr);
        assert_eq!(json["ok"], Value::Bool(true));
        assert_eq!(json["rows"], serde_json::json!([[2]]));

        // 7. Validation errors return structured error JSON and set dinky_last_error().
        let bad_params = [
            "{\"not\": \"an array\"}",
            "[{\"unknown_obj\": 1}]",
            "[{\"blob_b64\": \"!!!not-base64!!!\"}]",
            "[[1, 2]]",
            "not json",
        ];
        for raw in bad_params {
            let sql_c = CString::new("SELECT ?").unwrap();
            let p_c = CString::new(raw).unwrap();
            let ptr = dinky_exec_params_json(h, sql_c.as_ptr(), p_c.as_ptr());
            let j: Value = serde_json::from_str(&read_cstr(ptr)).unwrap();
            dinky_free_string(ptr);
            assert_eq!(j["ok"], Value::Bool(false), "expected error for {raw}: {j}");
            assert!(!j["error"].as_str().unwrap().is_empty());
            assert_eq!(read_cstr(dinky_last_error()), j["error"].as_str().unwrap());
        }

        dinky_close(h);
    }
}

#[test]
fn exec_params_transactions_commit_rollback_and_savepoint() {
    let tmp = TempDb::new("exec_params_tx");
    let path = tmp.path_cstr();
    // SAFETY: Exercises C ABI functions with valid NUL-terminated CStrings and a handle owned by this test.
    unsafe {
        let h = dinky_open(path.as_ptr(), ptr::null());
        assert!(!h.is_null());

        let r = exec_and_parse(
            h,
            "CREATE TABLE ledger (id INTEGER PRIMARY KEY AUTO_INCREMENT, label TEXT NOT NULL)",
        );
        assert_eq!(r["ok"], Value::Bool(true));

        // 1. BEGIN + INSERT + ROLLBACK leaves table empty.
        assert_eq!(exec_and_parse(h, "BEGIN")["ok"], Value::Bool(true));
        let r = exec_params_and_parse(
            h,
            "INSERT INTO ledger (label) VALUES (?)",
            &serde_json::json!(["rolled-back"]),
        );
        assert_eq!(r["ok"], Value::Bool(true));
        assert_eq!(exec_and_parse(h, "ROLLBACK")["ok"], Value::Bool(true));

        let r = exec_and_parse(h, "SELECT COUNT(*) FROM ledger");
        assert_eq!(r["rows"], serde_json::json!([[0]]));

        // 2. BEGIN + SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT preserves only pre-savepoint row.
        assert_eq!(exec_and_parse(h, "BEGIN")["ok"], Value::Bool(true));
        let r = exec_params_and_parse(
            h,
            "INSERT INTO ledger (label) VALUES (?)",
            &serde_json::json!(["kept"]),
        );
        assert_eq!(r["ok"], Value::Bool(true));
        assert_eq!(exec_and_parse(h, "SAVEPOINT sp1")["ok"], Value::Bool(true));
        let r = exec_params_and_parse(
            h,
            "INSERT INTO ledger (label) VALUES (?)",
            &serde_json::json!(["discarded"]),
        );
        assert_eq!(r["ok"], Value::Bool(true));
        assert_eq!(
            exec_and_parse(h, "ROLLBACK TO SAVEPOINT sp1")["ok"],
            Value::Bool(true)
        );
        assert_eq!(exec_and_parse(h, "COMMIT")["ok"], Value::Bool(true));

        let r = exec_and_parse(h, "SELECT label FROM ledger ORDER BY id");
        assert_eq!(r["ok"], Value::Bool(true));
        assert_eq!(r["rows"], serde_json::json!([["kept"]]));

        dinky_close(h);
    }
}
