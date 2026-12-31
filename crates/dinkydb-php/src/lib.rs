//! `dinkydb-php` (`dinkydb.so`) — Native Rust Zend PHP 8.5 NTS (`API20250925,NTS`) Extension.
//!
//! Ownership: exposes the 100% original `DinkyDb\*` PHP 8.5 object model (`Client`, `Plan`,
//! `Cursor`, `WriteReceipt`, `WorkerStats`, `Vector`, `Decimal`, `JsonDoc`, `Isolation`,
//! `RowShape`, and `Error` subclasses) backed by worker-persistent `DNKY` v2 binary sockets,
//! W-TinyLFU `CountMinSketch` plan caches, shape-cloned Zend `HashTable`s, refcounted dictionary
//! `zend_string`s, `BinaryFuse8` negative filters, and `RSHUTDOWN` anti-poisoning session resets.
//! Forbidden dependencies: zero legacy external DB client driver symbols or naming.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod shm;
mod zend;

use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::ptr;

use dinkydb::{format_decimal, Value};
use dinkydb_server::{ColumnarMorsel, DEFAULT_DINKY_RPC_PORT, DEFAULT_DINKY_RPC_SOCKET};
use dinkydb_wire_client::{
    ClientPolicy, DecimalVal, EndpointSpec, ErrorKind, JsonExtracted, JsonNode, JsonTapeDoc,
    MorselOutcome, VectorF32, WireClientError, WorkerSession, WriteOutcome,
};
use zend::*;

// Re-export simd_hash_bytes helper cleanly through dinkydb_math.
#[inline]
fn hash_key_bytes(bytes: &[u8]) -> u64 {
    dinkydb_math::simd_hash_bytes(bytes)
}

// Keep unused warning quiet if helper alias isn't needed.
#[allow(dead_code)]
const _VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
const MODULE_NAME_CSTR: &[u8] = b"dinkydb\0";

// ======================================================================
// Per-FPM-Worker Persistent State (NTS: 1 OS thread per worker process)
// ======================================================================

#[derive(Clone, PartialEq, Eq, Hash)]
struct SessionKey {
    endpoint: EndpointSpec,
    initial_db: String,
}

#[derive(Default)]
struct WorkerState {
    policy: ClientPolicy,
    sessions: Vec<WorkerSession>,
    by_key: HashMap<SessionKey, usize>,
    interned_cols: HashMap<String, usize>,
}

/// Soft cap on simultaneously connected persistent sessions per PHP-FPM worker so
/// `M workers * N databases` cannot exhaust server `max_connections`.
const MAX_CONNECTED_SESSIONS_PER_WORKER: usize = 16;

impl WorkerState {
    fn enforce_connected_cap(&mut self, protect_idx: Option<usize>) {
        let connected = self.sessions.iter().filter(|s| s.is_connected()).count();
        if connected < MAX_CONNECTED_SESSIONS_PER_WORKER {
            return;
        }
        // Disconnect the least-recently-used idle (non-tx) session; it transparently reconnects on next use.
        if let Some((lru_idx, _)) = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(i, s)| Some(*i) != protect_idx && s.is_connected())
            .min_by_key(|(_, s)| s.last_tick())
        {
            let _ = self.sessions[lru_idx].disconnect_if_idle();
        }
    }

    fn get_or_connect(
        &mut self,
        endpoint: EndpointSpec,
        database: &str,
    ) -> Result<usize, WireClientError> {
        let clean_db = self.policy.validate_db_identifier(database)?;
        let key = SessionKey {
            endpoint: endpoint.clone(),
            initial_db: clean_db.clone(),
        };
        if let Some(&idx) = self.by_key.get(&key) {
            if !self.sessions[idx].is_connected() {
                self.enforce_connected_cap(Some(idx));
            }
            self.sessions[idx].use_database(&clean_db)?;
            return Ok(idx);
        }
        self.enforce_connected_cap(None);
        let session = WorkerSession::connect(endpoint, &clean_db, self.policy.clone())?;
        let idx = self.sessions.len();
        self.sessions.push(session);
        self.by_key.insert(key, idx);
        Ok(idx)
    }

    fn on_rinit(&mut self) {
        // Honor optional `-d dinkydb.max_queries_per_request=N` / `php.ini` ceiling (0 = unlimited for CLI batch scripts).
        // SAFETY: `zend_ini_long` safely returns `0` when an INI entry is unset.
        let ini_cap =
            unsafe { zend_ini_long(c"dinkydb.max_queries_per_request".as_ptr(), 31, false) };
        let cap = if ini_cap > 0 { ini_cap as u32 } else { 0 };
        self.policy.max_queries_per_request = cap;
        for sess in &mut self.sessions {
            sess.set_max_queries_per_request(cap);
            sess.on_request_init();
        }
    }

    fn on_rshutdown(&mut self) {
        for sess in &mut self.sessions {
            sess.on_request_shutdown();
        }
    }

    fn on_mshutdown(&mut self) {
        self.sessions.clear();
        self.by_key.clear();
        // Free permanent interned column `zend_string`s allocated via `libc::malloc`.
        for (_, ptr_usize) in self.interned_cols.drain() {
            let p = ptr_usize as *mut libc::c_void;
            if !p.is_null() {
                // SAFETY: Allocated via `libc::malloc` in `zstr_alloc_permanent_interned`.
                unsafe {
                    libc::free(p);
                }
            }
        }
    }
}

thread_local! {
    static WORKER: RefCell<WorkerState> = RefCell::new(WorkerState::default());
}

// ======================================================================
// Registered Zend Class Entries & Object Handlers (Populated in `MINIT`)
// ======================================================================

static mut CE_ISOLATION: *mut zend_class_entry = ptr::null_mut();
static mut CE_ROW_SHAPE: *mut zend_class_entry = ptr::null_mut();

static mut CE_ERROR: *mut zend_class_entry = ptr::null_mut();
static mut CE_CONNECTION_ERROR: *mut zend_class_entry = ptr::null_mut();
static mut CE_SYNTAX_ERROR: *mut zend_class_entry = ptr::null_mut();
static mut CE_CONSTRAINT_ERROR: *mut zend_class_entry = ptr::null_mut();
static mut CE_CONFLICT_ERROR: *mut zend_class_entry = ptr::null_mut();
static mut CE_LIMIT_ERROR: *mut zend_class_entry = ptr::null_mut();

static mut CE_CLIENT: *mut zend_class_entry = ptr::null_mut();
static mut CE_PLAN: *mut zend_class_entry = ptr::null_mut();
static mut CE_CURSOR: *mut zend_class_entry = ptr::null_mut();
static mut CE_WRITE_RECEIPT: *mut zend_class_entry = ptr::null_mut();
static mut CE_WORKER_STATS: *mut zend_class_entry = ptr::null_mut();
static mut CE_VECTOR: *mut zend_class_entry = ptr::null_mut();
static mut CE_DECIMAL: *mut zend_class_entry = ptr::null_mut();
static mut CE_JSON_DOC: *mut zend_class_entry = ptr::null_mut();

const ZERO_OBJECT_HANDLERS: zend_object_handlers = zend_object_handlers {
    offset: 0,
    _pad: 0,
    free_obj: None,
    dtor_obj: None,
    clone_obj: ptr::null(),
    _rest: [0; 208 - 32],
};

static mut HANDLERS_CLIENT: zend_object_handlers = ZERO_OBJECT_HANDLERS;
static mut HANDLERS_PLAN: zend_object_handlers = ZERO_OBJECT_HANDLERS;
static mut HANDLERS_CURSOR: zend_object_handlers = ZERO_OBJECT_HANDLERS;
static mut HANDLERS_VECTOR: zend_object_handlers = ZERO_OBJECT_HANDLERS;
static mut HANDLERS_DECIMAL: zend_object_handlers = ZERO_OBJECT_HANDLERS;
static mut HANDLERS_JSON_DOC: zend_object_handlers = ZERO_OBJECT_HANDLERS;

// ======================================================================
// Custom Rust Payloads Backed by `CustomObject<T>`
// ======================================================================

#[derive(Clone)]
struct ClientHandle {
    session_idx: usize,
}

#[derive(Clone)]
struct PlanHandle {
    session_idx: usize,
    raw_sql: String,
    param_count: usize,
}

struct CursorHandle {
    morsel: ColumnarMorsel,
    decoded_rows: Option<Vec<Vec<Value>>>,
    shape: PhpRowShape,
    pos: usize,
}

impl CursorHandle {
    fn new(morsel: ColumnarMorsel, shape: PhpRowShape) -> Self {
        Self {
            morsel,
            decoded_rows: None,
            shape,
            pos: 0,
        }
    }

    fn ensure_rows(&mut self) -> &[Vec<Value>] {
        if self.decoded_rows.is_none() {
            self.decoded_rows = Some(self.morsel.to_rows().unwrap_or_default());
        }
        self.decoded_rows.as_deref().unwrap_or(&[])
    }
}

unsafe extern "C" fn create_client_obj(ce: *mut zend_class_entry) -> *mut zend_object {
    // SAFETY: Allocates `CustomObject<ClientHandle>` with `HANDLERS_CLIENT`.
    unsafe {
        CustomObject::<ClientHandle>::alloc(
            ce,
            ptr::addr_of!(HANDLERS_CLIENT),
            ClientHandle { session_idx: 0 },
        )
    }
}

unsafe extern "C" fn create_plan_obj(ce: *mut zend_class_entry) -> *mut zend_object {
    // SAFETY: Allocates `CustomObject<PlanHandle>` with `HANDLERS_PLAN`.
    unsafe {
        CustomObject::<PlanHandle>::alloc(
            ce,
            ptr::addr_of!(HANDLERS_PLAN),
            PlanHandle {
                session_idx: 0,
                raw_sql: String::new(),
                param_count: 0,
            },
        )
    }
}

unsafe extern "C" fn create_cursor_obj(ce: *mut zend_class_entry) -> *mut zend_object {
    // SAFETY: Allocates `CustomObject<CursorHandle>` with `HANDLERS_CURSOR`.
    unsafe {
        CustomObject::<CursorHandle>::alloc(
            ce,
            ptr::addr_of!(HANDLERS_CURSOR),
            CursorHandle::new(
                ColumnarMorsel {
                    columns: Vec::new(),
                    row_count: 0,
                    lanes: Vec::new(),
                },
                PhpRowShape::Map,
            ),
        )
    }
}

unsafe extern "C" fn create_vector_obj(ce: *mut zend_class_entry) -> *mut zend_object {
    // SAFETY: Allocates `CustomObject<VectorF32>` with `HANDLERS_VECTOR`.
    unsafe {
        CustomObject::<VectorF32>::alloc(
            ce,
            ptr::addr_of!(HANDLERS_VECTOR),
            VectorF32::from_vec(vec![0.0]).expect("non-empty placeholder"),
        )
    }
}

unsafe extern "C" fn create_decimal_obj(ce: *mut zend_class_entry) -> *mut zend_object {
    // SAFETY: Allocates `CustomObject<DecimalVal>` with `HANDLERS_DECIMAL`.
    unsafe {
        CustomObject::<DecimalVal>::alloc(
            ce,
            ptr::addr_of!(HANDLERS_DECIMAL),
            DecimalVal {
                mantissa: 0,
                scale: 0,
            },
        )
    }
}

unsafe extern "C" fn create_jsondoc_obj(ce: *mut zend_class_entry) -> *mut zend_object {
    // SAFETY: Allocates `CustomObject<JsonTapeDoc>` with `HANDLERS_JSON_DOC`.
    unsafe {
        CustomObject::<JsonTapeDoc>::alloc(
            ce,
            ptr::addr_of!(HANDLERS_JSON_DOC),
            JsonTapeDoc::parse("null").expect("valid null literal"),
        )
    }
}

// ======================================================================
// Exception Throwing & Panic Isolation Boundary
// ======================================================================

// SAFETY: Invoked inside an active PHP call frame after `MINIT` registered exception classes.
unsafe fn throw_wire_error(err: &WireClientError) {
    // SAFETY: Selects registered `DinkyDb\*Error` class entry and populates `$sqlState` property.
    unsafe {
        let ce = match err.kind {
            ErrorKind::Connection => CE_CONNECTION_ERROR,
            ErrorKind::Syntax => CE_SYNTAX_ERROR,
            ErrorKind::Constraint => CE_CONSTRAINT_ERROR,
            ErrorKind::Conflict => CE_CONFLICT_ERROR,
            ErrorKind::Limit => CE_LIMIT_ERROR,
            ErrorKind::General => CE_ERROR,
        };
        let target_ce = if ce.is_null() {
            spl_ce_RuntimeException
        } else {
            ce
        };
        let clean = err.message.replace('\0', " ");
        let c_msg = CString::new(clean).unwrap_or_else(|_| c"DinkyDB error".to_owned());
        let ex_obj = zend_throw_exception(target_ce, c_msg.as_ptr(), 0);
        if !ex_obj.is_null() && !CE_ERROR.is_null() {
            let st_zstr = zstr_alloc_emalloc(err.sql_state.as_bytes());
            zend_update_property_str(CE_ERROR, ex_obj, c"sqlState".as_ptr(), 8, st_zstr);
            // `zend_update_property_str` increments refcount; release our local reference.
            if (*st_zstr).gc.refcount > 1 {
                (*st_zstr).gc.refcount -= 1;
            } else {
                _efree(st_zstr.cast());
            }
        }
    }
}

#[inline]
// SAFETY: Caller passes valid Zend `return_value` pointer inside an active PHP method frame.
unsafe fn ffi_guard<F>(return_value: *mut zval, body: F)
where
    F: FnOnce() -> Result<(), WireClientError>,
{
    let outcome = catch_unwind(AssertUnwindSafe(body));
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            // SAFETY: Active PHP call frame.
            unsafe {
                zval_set_null(return_value);
                throw_wire_error(&err);
            }
        }
        Err(_) => {
            let panic_err = WireClientError::new(
                ErrorKind::General,
                "HY000",
                "internal Rust panic intercepted at dinkydb.so FFI boundary",
            );
            // SAFETY: Active PHP call frame.
            unsafe {
                zval_set_null(return_value);
                throw_wire_error(&panic_err);
            }
        }
    }
}

// ======================================================================
// PHP Argument Parsing & Typed Parameter Extraction (`zval` -> `Value`)
// ======================================================================

// SAFETY: Caller ensures `ex` is a valid Zend call frame and `idx_1 <= call_num_args(ex)`.
unsafe fn arg_as_string(
    ex: *mut zend_execute_data,
    idx_1: usize,
    name: &str,
) -> Result<String, WireClientError> {
    // SAFETY: Caller verified `idx_1 <= call_num_args(ex)`.
    unsafe {
        let zv = zval_deref(call_arg(ex, idx_1));
        match zval_type(zv) {
            IS_STRING => {
                let bytes = zstr_as_bytes((*zv).value.str_);
                Ok(String::from_utf8_lossy(bytes).into_owned())
            }
            IS_LONG => Ok((*zv).value.lval.to_string()),
            IS_DOUBLE => Ok((*zv).value.dval.to_string()),
            _ => Err(WireClientError::new(
                ErrorKind::Syntax,
                "22023",
                format!("argument ${name} must be a string"),
            )),
        }
    }
}

// SAFETY: Caller ensures `ex` is a valid Zend call frame and `idx_1 <= call_num_args(ex)`.
unsafe fn arg_as_bytes<'a>(
    ex: *mut zend_execute_data,
    idx_1: usize,
    name: &str,
) -> Result<&'a [u8], WireClientError> {
    // SAFETY: Caller verified `idx_1 <= call_num_args(ex)`.
    unsafe {
        let zv = zval_deref(call_arg(ex, idx_1));
        if zval_type(zv) == IS_STRING {
            Ok(zstr_as_bytes((*zv).value.str_))
        } else {
            Err(WireClientError::new(
                ErrorKind::Syntax,
                "22023",
                format!("argument ${name} must be a binary string"),
            ))
        }
    }
}

// SAFETY: Caller ensures `ex` is a valid Zend call frame.
unsafe fn arg_as_opt_string(
    ex: *mut zend_execute_data,
    idx_1: usize,
    name: &str,
) -> Result<Option<String>, WireClientError> {
    // SAFETY: Bounds check against `call_num_args(ex)`.
    unsafe {
        if idx_1 > call_num_args(ex) {
            return Ok(None);
        }
        let zv = zval_deref(call_arg(ex, idx_1));
        if zval_type(zv) == IS_NULL {
            Ok(None)
        } else {
            arg_as_string(ex, idx_1, name).map(Some)
        }
    }
}

// SAFETY: Caller ensures `ex` is a valid Zend call frame.
unsafe fn arg_as_i64(
    ex: *mut zend_execute_data,
    idx_1: usize,
    default: i64,
    name: &str,
) -> Result<i64, WireClientError> {
    // SAFETY: Bounds check against `call_num_args(ex)`.
    unsafe {
        if idx_1 > call_num_args(ex) {
            return Ok(default);
        }
        let zv = zval_deref(call_arg(ex, idx_1));
        match zval_type(zv) {
            IS_NULL => Ok(default),
            IS_LONG => Ok((*zv).value.lval),
            IS_TRUE => Ok(1),
            IS_FALSE => Ok(0),
            IS_OBJECT => extract_backed_enum_int((*zv).value.obj).ok_or_else(|| {
                WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    format!("argument ${name} must be an int or int-backed enum"),
                )
            }),
            _ => Err(WireClientError::new(
                ErrorKind::Syntax,
                "22023",
                format!("argument ${name} must be an int"),
            )),
        }
    }
}

// SAFETY: `obj` is either null or a valid live `*mut zend_object` from the current call frame.
unsafe fn extract_backed_enum_int(obj: *mut zend_object) -> Option<i64> {
    // SAFETY: `zend_read_property` with `silent = true` safely probes `->value` on enum objects.
    unsafe {
        if obj.is_null() {
            return None;
        }
        let mut rv = zval {
            value: zend_value { lval: 0 },
            u1: u32::from(IS_UNDEF),
            u2: 0,
        };
        let prop = zend_read_property((*obj).ce, obj, c"value".as_ptr(), 5, true, &mut rv);
        if prop.is_null() {
            return None;
        }
        let deref = zval_deref(prop);
        if zval_type(deref) == IS_LONG {
            Some((*deref).value.lval)
        } else {
            None
        }
    }
}

type ExtractedParams = (Vec<Value>, Vec<(String, Value)>);

/// Converts a PHP parameter array (`[v0, v1]` or `[':slug' => 'au', 'limit' => 10]`) into
/// `(positional_values, named_values)` ready for [`dinkydb_wire_client::WorkerSession`].
// SAFETY: Caller passes a valid Zend call-frame `execute_data` pointer.
unsafe fn extract_sql_params(
    ex: *mut zend_execute_data,
    idx_1: usize,
) -> Result<ExtractedParams, WireClientError> {
    // SAFETY: Bounds check + Zend array iteration over `arData[0..nNumUsed]`.
    unsafe {
        if idx_1 > call_num_args(ex) {
            return Ok((Vec::new(), Vec::new()));
        }
        let zv = zval_deref(call_arg(ex, idx_1));
        match zval_type(zv) {
            IS_NULL => return Ok((Vec::new(), Vec::new())),
            IS_ARRAY => {}
            _ => {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "SQL $params must be an array",
                ))
            }
        }

        let ht = (*zv).value.arr;
        let used = (*ht).nNumUsed as usize;
        if used == 0 || ((*ht).u_flags & HASH_FLAG_UNINITIALIZED) != 0 {
            return Ok((Vec::new(), Vec::new()));
        }

        let is_packed = ((*ht).u_flags & HASH_FLAG_PACKED) != 0;
        let mut positional = Vec::new();
        let mut named = Vec::new();

        if is_packed {
            positional.reserve(used);
            let zvals = (*ht).arData.cast::<zval>();
            for i in 0..used {
                let item = zvals.add(i);
                if zval_type(item) == IS_UNDEF {
                    continue;
                }
                positional.push(zval_to_dinky_param(item)?);
            }
        } else {
            let buckets = (*ht).arData;
            for i in 0..used {
                let b = buckets.add(i);
                if zval_type(&(*b).val) == IS_UNDEF {
                    continue;
                }
                let val = zval_to_dinky_param(ptr::addr_of_mut!((*b).val))?;
                if (*b).key.is_null() {
                    // Integer key inside mixed HashTable (`0`-based or `1`-based positional index).
                    let idx_key = (*b).h as i64;
                    if idx_key == positional.len() as i64 {
                        positional.push(val);
                    } else {
                        named.push((idx_key.to_string(), val));
                    }
                } else {
                    let key_str = String::from_utf8_lossy(zstr_as_bytes((*b).key)).into_owned();
                    named.push((key_str, val));
                }
            }
        }
        Ok((positional, named))
    }
}

// SAFETY: Caller passes a valid non-null `zval` pointer from a live Zend array slot.
unsafe fn zval_to_dinky_param(raw_zv: *mut zval) -> Result<Value, WireClientError> {
    // SAFETY: `zval_deref` handles `IS_REFERENCE` (`bindParam` style variables).
    unsafe {
        let zv = zval_deref(raw_zv);
        match zval_type(zv) {
            IS_NULL => Ok(Value::Null),
            IS_FALSE => Ok(Value::Bool(false)),
            IS_TRUE => Ok(Value::Bool(true)),
            IS_LONG => Ok(Value::Int((*zv).value.lval)),
            IS_DOUBLE => Ok(Value::Float((*zv).value.dval)),
            IS_STRING => {
                let bytes = zstr_as_bytes((*zv).value.str_);
                match std::str::from_utf8(bytes) {
                    Ok(s) => Ok(Value::Text(s.to_string())),
                    Err(_) => Ok(Value::Blob(bytes.to_vec())),
                }
            }
            IS_OBJECT => {
                let obj = (*zv).value.obj;
                let ce = (*obj).ce;
                if ce == CE_VECTOR {
                    let w = CustomObject::<VectorF32>::from_zend_obj(obj);
                    let v = w.inner.as_ref().expect("Vector initialized");
                    return Ok(Value::Blob(v.to_le_bytes()));
                }
                if ce == CE_DECIMAL {
                    let w = CustomObject::<DecimalVal>::from_zend_obj(obj);
                    let d = w.inner.as_ref().expect("Decimal initialized");
                    return Ok(Value::Decimal(d.mantissa, d.scale));
                }
                if ce == CE_JSON_DOC {
                    let w = CustomObject::<JsonTapeDoc>::from_zend_obj(obj);
                    let j = w.inner.as_ref().expect("JsonDoc initialized");
                    return Ok(Value::Text(j.as_str().to_string()));
                }
                // Check PHP 8.1+ BackedEnum (`->value` property).
                let mut rv = zval {
                    value: zend_value { lval: 0 },
                    u1: u32::from(IS_UNDEF),
                    u2: 0,
                };
                let prop = zend_read_property(ce, obj, c"value".as_ptr(), 5, true, &mut rv);
                if !prop.is_null() {
                    let p = zval_deref(prop);
                    match zval_type(p) {
                        IS_LONG => return Ok(Value::Int((*p).value.lval)),
                        IS_STRING => {
                            let s = String::from_utf8_lossy(zstr_as_bytes((*p).value.str_))
                                .into_owned();
                            return Ok(Value::Text(s));
                        }
                        _ => {}
                    }
                }
                Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "unsupported object type in SQL $params (expected Vector, Decimal, JsonDoc, or BackedEnum)",
                ))
            }
            _ => Err(WireClientError::new(
                ErrorKind::Syntax,
                "22023",
                "unsupported PHP value type in SQL $params",
            )),
        }
    }
}

#[inline]
// SAFETY: Invoked only from instance methods registered on `CE_CLIENT`.
unsafe fn this_client(ex: *mut zend_execute_data) -> Result<ClientHandle, WireClientError> {
    // SAFETY: Method called on an initialized `DinkyDb\Client` instance (`ex->This`).
    unsafe {
        let obj = (*ex).This.value.obj;
        let w = CustomObject::<ClientHandle>::from_zend_obj(obj);
        w.inner.clone().ok_or_else(|| {
            WireClientError::new(
                ErrorKind::Connection,
                "08003",
                "DinkyDb\\Client was not initialized via Client::unix() or Client::tcp()",
            )
        })
    }
}

#[inline]
// SAFETY: Invoked only from instance methods registered on `CE_PLAN`.
unsafe fn this_plan(ex: *mut zend_execute_data) -> Result<PlanHandle, WireClientError> {
    // SAFETY: Method called on an initialized `DinkyDb\Plan` instance.
    unsafe {
        let obj = (*ex).This.value.obj;
        let w = CustomObject::<PlanHandle>::from_zend_obj(obj);
        w.inner.clone().ok_or_else(|| {
            WireClientError::new(ErrorKind::Syntax, "HY000", "uninitialized DinkyDb\\Plan")
        })
    }
}

// SAFETY: Caller passes writable `return_value` inside an active PHP request after `MINIT`.
unsafe fn build_write_receipt_zval(out: WriteOutcome, return_value: *mut zval) {
    // SAFETY: Allocates `CE_WRITE_RECEIPT` standard object and sets `affected` & `autoId`.
    unsafe {
        let prop_cnt = (*CE_WRITE_RECEIPT).default_properties_count.max(1) as usize;
        let bytes =
            std::mem::size_of::<zend_object>() + (prop_cnt - 1) * std::mem::size_of::<zval>();
        let raw = _emalloc(bytes).cast::<u8>();
        ptr::write_bytes(raw, 0, bytes);
        let obj = raw.cast::<zend_object>();
        zend_object_std_init(obj, CE_WRITE_RECEIPT);
        object_properties_init(obj, CE_WRITE_RECEIPT);
        (*obj).handlers = ptr::addr_of!(std_object_handlers);
        zend_update_property_long(
            CE_WRITE_RECEIPT,
            obj,
            c"affected".as_ptr(),
            8,
            out.affected as i64,
        );
        zend_update_property_long(
            CE_WRITE_RECEIPT,
            obj,
            c"autoId".as_ptr(),
            6,
            out.auto_id as i64,
        );
        zval_set_object(return_value, obj);
    }
}

// SAFETY: Caller passes writable `return_value` inside an active PHP request after `MINIT`.
unsafe fn build_cursor_zval(morsel: ColumnarMorsel, shape: PhpRowShape, return_value: *mut zval) {
    // SAFETY: Allocates `CustomObject<CursorHandle>` under `CE_CURSOR`.
    unsafe {
        let obj = CustomObject::<CursorHandle>::alloc(
            CE_CURSOR,
            ptr::addr_of!(HANDLERS_CURSOR),
            CursorHandle::new(morsel, shape),
        );
        zval_set_object(return_value, obj);
    }
}

// ======================================================================
// `DinkyDb\Client` Methods
// ======================================================================

unsafe extern "C" fn zif_client_unix(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            if call_num_args(ex) < 1 {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "Client::unix() requires $database",
                ));
            }
            let db = arg_as_string(ex, 1, "database")?;
            let sock = arg_as_opt_string(ex, 2, "socketPath")?
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_DINKY_RPC_SOCKET.to_string());
            let timeout_ms = arg_as_i64(ex, 3, 5_000, "timeoutMs")?.max(100) as u64;

            let idx = WORKER.with(|w| {
                w.borrow_mut().get_or_connect(
                    EndpointSpec::Unix {
                        socket_path: PathBuf::from(sock),
                        timeout_ms,
                    },
                    &db,
                )
            })?;
            let obj = CustomObject::<ClientHandle>::alloc(
                CE_CLIENT,
                ptr::addr_of!(HANDLERS_CLIENT),
                ClientHandle { session_idx: idx },
            );
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_tcp(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            if call_num_args(ex) < 1 {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "Client::tcp() requires $database",
                ));
            }
            let db = arg_as_string(ex, 1, "database")?;
            let host = arg_as_opt_string(ex, 2, "host")?
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "127.0.0.1".to_string());
            let port = arg_as_i64(ex, 3, i64::from(DEFAULT_DINKY_RPC_PORT), "port")?;
            if !(1..=65535).contains(&port) {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    format!("invalid TCP port {port}"),
                ));
            }
            let token = arg_as_opt_string(ex, 4, "token")?;
            let timeout_ms = arg_as_i64(ex, 5, 5_000, "timeoutMs")?.max(100) as u64;

            let idx = WORKER.with(|w| {
                w.borrow_mut().get_or_connect(
                    EndpointSpec::Tcp {
                        host,
                        port: port as u16,
                        token,
                        timeout_ms,
                    },
                    &db,
                )
            })?;
            let obj = CustomObject::<ClientHandle>::alloc(
                CE_CLIENT,
                ptr::addr_of!(HANDLERS_CLIENT),
                ClientHandle { session_idx: idx },
            );
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_use_database(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`ex` and `return_value` valid for call duration).
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let db = arg_as_string(ex, 1, "database")?;
            // Rebind this PHP Client object's `session_idx` to the target `(endpoint, db)` session
            // rather than mutating a shared session in place (prevents cross-handle aliasing).
            let new_idx = WORKER.with(|w| -> Result<usize, WireClientError> {
                let mut state = w.borrow_mut();
                let endpoint = state.sessions[h.session_idx].endpoint().clone();
                state.get_or_connect(endpoint, &db)
            })?;
            let obj = (*ex).This.value.obj;
            let w = CustomObject::<ClientHandle>::from_zend_obj(obj);
            if let Some(ref mut inner) = w.inner {
                inner.session_idx = new_idx;
            }
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_current_database(
    ex: *mut zend_execute_data,
    return_value: *mut zval,
) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let db = WORKER.with(|w| {
                w.borrow().sessions[h.session_idx]
                    .current_database()
                    .to_string()
            });
            zval_set_bytes(return_value, db.as_bytes());
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_query(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let (pos, named) = extract_sql_params(ex, 2)?;
            let shape = PhpRowShape::from_i64(arg_as_i64(ex, 3, 0, "shape")?);
            let morsel = WORKER.with(|w| {
                match w.borrow_mut().sessions[h.session_idx].query_morsel(&sql, &pos, &named)? {
                    MorselOutcome::Morsel(m) => Ok(m),
                    MorselOutcome::Affected(_) => Ok(ColumnarMorsel {
                        columns: Vec::new(),
                        row_count: 0,
                        lanes: Vec::new(),
                    }),
                }
            })?;
            build_cursor_zval(morsel, shape, return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_all(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let (pos, named) = extract_sql_params(ex, 2)?;
            let shape = PhpRowShape::from_i64(arg_as_i64(ex, 3, 0, "shape")?);
            let arr = WORKER.with(|w| -> Result<*mut zend_array, WireClientError> {
                let mut state = w.borrow_mut();
                let outcome = state.sessions[h.session_idx].query_morsel(&sql, &pos, &named)?;
                match outcome {
                    MorselOutcome::Morsel(m) => {
                        Ok(materialize_morsel_all(&m, shape, &mut state.interned_cols))
                    }
                    MorselOutcome::Affected(_) => Ok(_zend_new_array_0()),
                }
            })?;
            zval_set_array(return_value, arr);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_row(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let (pos, named) = extract_sql_params(ex, 2)?;
            let shape = PhpRowShape::from_i64(arg_as_i64(ex, 3, 0, "shape")?);
            let outcome = WORKER.with(|w| {
                w.borrow_mut().sessions[h.session_idx].query_morsel(&sql, &pos, &named)
            })?;
            if let MorselOutcome::Morsel(m) = outcome {
                if m.row_count > 0 {
                    let rows = m.to_rows().unwrap_or_default();
                    if let Some(first) = rows.first() {
                        materialize_single_row(&m.columns, first, shape, return_value);
                        return Ok(());
                    }
                }
            }
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_value(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let (pos, named) = extract_sql_params(ex, 2)?;
            let opt = WORKER.with(|w| {
                w.borrow_mut().sessions[h.session_idx].query_scalar(&sql, &pos, &named)
            })?;
            match opt {
                Some(val) => value_into_zval(return_value, &val),
                None => {
                    if call_num_args(ex) >= 3 {
                        let def = zval_deref(call_arg(ex, 3));
                        copy_zval_addref(return_value, def);
                    } else {
                        zval_set_null(return_value);
                    }
                }
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_column(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let (pos, named) = extract_sql_params(ex, 2)?;
            let col_idx = arg_as_i64(ex, 3, 0, "columnIndex")?.max(0) as usize;
            let outcome = WORKER.with(|w| {
                w.borrow_mut().sessions[h.session_idx].query_morsel(&sql, &pos, &named)
            })?;
            match outcome {
                MorselOutcome::Morsel(m) if m.row_count > 0 && col_idx < m.columns.len() => {
                    let arr = materialize_single_column(&m, col_idx);
                    zval_set_array(return_value, arr);
                }
                _ => zval_set_array(return_value, _zend_new_array_0()),
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_execute(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let (pos, named) = extract_sql_params(ex, 2)?;
            let out = WORKER.with(|w| {
                w.borrow_mut().sessions[h.session_idx].execute_write(&sql, &pos, &named)
            })?;
            build_write_receipt_zval(out, return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_exec_affected(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let (pos, named) = extract_sql_params(ex, 2)?;
            let out = WORKER.with(|w| {
                w.borrow_mut().sessions[h.session_idx].execute_write(&sql, &pos, &named)
            })?;
            zval_set_long(return_value, out.affected as i64);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_last_auto_id(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let id = WORKER.with(|w| w.borrow().sessions[h.session_idx].last_auto_id);
            zval_set_long(return_value, id as i64);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_compile(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let sql = arg_as_string(ex, 1, "sql")?;
            let param_count = WORKER.with(|w| -> Result<usize, WireClientError> {
                let mut state = w.borrow_mut();
                let _ = state.sessions[h.session_idx].prepare_cached(&sql)?;
                let tpl = dinkydb_wire_client::compile_sql_template(&sql);
                Ok(tpl.slots.len())
            })?;
            let obj = CustomObject::<PlanHandle>::alloc(
                CE_PLAN,
                ptr::addr_of!(HANDLERS_PLAN),
                PlanHandle {
                    session_idx: h.session_idx,
                    raw_sql: sql,
                    param_count,
                },
            );
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_begin(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let iso = arg_as_i64(ex, 1, 0, "isolation")?;
            WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].begin(iso == 1))?;
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_commit(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].commit())?;
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_rollback(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].rollback())?;
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_in_transaction(
    ex: *mut zend_execute_data,
    return_value: *mut zval,
) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let active = WORKER.with(|w| w.borrow().sessions[h.session_idx].in_tx);
            zval_set_bool(return_value, active);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_transact(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            if call_num_args(ex) < 1 {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "Client::transact() requires callable $work",
                ));
            }
            let cb_zv = zval_deref(call_arg(ex, 1));
            if !zend_is_callable(cb_zv, 0, ptr::null_mut()) {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "Client::transact() argument #1 ($work) must be callable",
                ));
            }
            let iso = arg_as_i64(ex, 2, 0, "isolation")?;
            let retries = arg_as_i64(ex, 3, 3, "conflictRetries")?.clamp(0, 16) as u32;

            let already_in_tx = WORKER.with(|w| w.borrow().sessions[h.session_idx].in_tx);
            if already_in_tx {
                let sp_name = WORKER.with(|w| {
                    let mut st = w.borrow_mut();
                    let s = &mut st.sessions[h.session_idx];
                    s.savepoint_depth += 1;
                    format!("dinky_sp_{}", s.savepoint_depth)
                });
                WORKER.with(|w| {
                    w.borrow_mut().sessions[h.session_idx].execute_write(
                        &format!("SAVEPOINT {sp_name}"),
                        &[],
                        &[],
                    )
                })?;

                let call_ok = invoke_php_callback_with_this(ex, cb_zv, return_value);
                if call_ok {
                    let _ = WORKER.with(|w| {
                        let mut st = w.borrow_mut();
                        let s = &mut st.sessions[h.session_idx];
                        s.savepoint_depth = s.savepoint_depth.saturating_sub(1);
                        s.execute_write(&format!("RELEASE SAVEPOINT {sp_name}"), &[], &[])
                    });
                    return Ok(());
                } else {
                    let _ = WORKER.with(|w| {
                        let mut st = w.borrow_mut();
                        let s = &mut st.sessions[h.session_idx];
                        s.savepoint_depth = s.savepoint_depth.saturating_sub(1);
                        s.execute_write(&format!("ROLLBACK TO SAVEPOINT {sp_name}"), &[], &[])
                    });
                    // PHP exception is already pending in EG(exception); leave it intact!
                    return Ok(());
                }
            }

            let max_attempts = retries + 1;
            for attempt in 0..max_attempts {
                WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].begin(iso == 1))?;
                let call_ok = invoke_php_callback_with_this(ex, cb_zv, return_value);
                if call_ok {
                    match WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].commit()) {
                        Ok(()) => return Ok(()),
                        Err(err)
                            if err.kind == ErrorKind::Conflict && attempt + 1 < max_attempts =>
                        {
                            let _ =
                                WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].rollback());
                            zval_ptr_dtor(return_value);
                            zval_set_null(return_value);
                            let sleep_us = WORKER.with(|w| {
                                w.borrow_mut().sessions[h.session_idx]
                                    .next_conflict_backoff_us(attempt)
                            });
                            std::thread::sleep(std::time::Duration::from_micros(sleep_us));
                            continue;
                        }
                        Err(err) => {
                            let _ =
                                WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].rollback());
                            zval_ptr_dtor(return_value);
                            return Err(err);
                        }
                    }
                } else {
                    let _ = WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].rollback());
                    // Re-surface pending PHP userland exception directly without overwriting it.
                    return Ok(());
                }
            }
            Ok(())
        });
    }
}

// SAFETY: Caller verified `cb_zv` is callable and `ex->This` is a live `DinkyDb\Client` object.
unsafe fn invoke_php_callback_with_this(
    ex: *mut zend_execute_data,
    cb_zv: *mut zval,
    return_value: *mut zval,
) -> bool {
    // SAFETY: Invokes callable `$work($this)` via `zend_call_function`, incrementing `$this` refcount
    // across the call frame so `$this` cannot be dropped mid-closure.
    unsafe {
        let this_obj = (*ex).This.value.obj;
        (*this_obj).gc.refcount += 1;
        let mut arg_this = zval {
            value: zend_value { obj: this_obj },
            u1: IS_OBJECT_EX,
            u2: 0,
        };
        (*return_value).value.lval = 0;
        (*return_value).u1 = u32::from(IS_UNDEF);
        let mut fn_copy = *cb_zv;
        let mut fci = zend_fcall_info {
            size: std::mem::size_of::<zend_fcall_info>(),
            function_name: fn_copy,
            retval: return_value,
            params: &mut arg_this,
            object: ptr::null_mut(),
            param_count: 1,
            _pad: 0,
            named_params: ptr::null_mut(),
        };
        let _ = &mut fn_copy;
        let mut fcc: zend_fcall_info_cache = std::mem::zeroed();
        let rc = zend_call_function(&mut fci, &mut fcc);
        zval_ptr_dtor(&mut arg_this);
        if rc != SUCCESS || zval_type(return_value) == IS_UNDEF {
            zval_set_null(return_value);
            return false;
        }
        true
    }
}

unsafe extern "C" fn zif_client_register_neg_filter(
    ex: *mut zend_execute_data,
    return_value: *mut zval,
) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let tag = arg_as_string(ex, 1, "tag")?;
            if call_num_args(ex) < 2 {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "registerNegativeFilter() requires $keys array",
                ));
            }
            let arr_zv = zval_deref(call_arg(ex, 2));
            if zval_type(arr_zv) != IS_ARRAY {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "$keys must be an array",
                ));
            }
            let epoch = arg_as_i64(ex, 3, 0, "epoch")?.max(0) as u64;
            let ht = (*arr_zv).value.arr;
            let used = (*ht).nNumUsed as usize;
            let is_packed = ((*ht).u_flags & HASH_FLAG_PACKED) != 0;
            let mut hashes = Vec::with_capacity(used);

            if used > 0 && ((*ht).u_flags & HASH_FLAG_UNINITIALIZED) == 0 {
                if is_packed {
                    let zvals = (*ht).arData.cast::<zval>();
                    for i in 0..used {
                        let item = zval_deref(zvals.add(i));
                        match zval_type(item) {
                            IS_STRING => {
                                hashes.push(hash_key_bytes(zstr_as_bytes((*item).value.str_)))
                            }
                            IS_LONG => hashes
                                .push(hash_key_bytes((*item).value.lval.to_string().as_bytes())),
                            _ => {}
                        }
                    }
                } else {
                    let buckets = (*ht).arData;
                    for i in 0..used {
                        let b = buckets.add(i);
                        let item = zval_deref(ptr::addr_of_mut!((*b).val));
                        match zval_type(item) {
                            IS_STRING => {
                                hashes.push(hash_key_bytes(zstr_as_bytes((*item).value.str_)))
                            }
                            IS_LONG => hashes
                                .push(hash_key_bytes((*item).value.lval.to_string().as_bytes())),
                            _ => {}
                        }
                    }
                }
            }

            WORKER.with(|w| {
                w.borrow_mut().sessions[h.session_idx]
                    .register_negative_filter(&tag, &hashes, epoch)
            })?;
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_might_contain_key(
    ex: *mut zend_execute_data,
    return_value: *mut zval,
) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let tag = arg_as_string(ex, 1, "tag")?;
            let key = arg_as_string(ex, 2, "key")?;
            let epoch = arg_as_i64(ex, 3, 0, "epoch")?.max(0) as u64;
            let hit = WORKER.with(|w| {
                w.borrow().sessions[h.session_idx].might_contain_key(&tag, key.as_bytes(), epoch)
            });
            zval_set_bool(return_value, hit);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_set_max_queries(
    ex: *mut zend_execute_data,
    return_value: *mut zval,
) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let cap = arg_as_i64(ex, 1, 0, "maxQueries")?.max(0) as u32;
            WORKER.with(|w| {
                w.borrow_mut().sessions[h.session_idx].set_max_queries_per_request(cap);
            });
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_server_status(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let st = WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].server_status())?;
            let ht = _zend_new_array(16);
            put_assoc_str(ht, "version", &st.version);
            put_assoc_long(ht, "uptime_secs", st.uptime_secs as i64);
            put_assoc_long(ht, "buffer_pool_mib", st.buffer_pool_mib as i64);
            put_assoc_long(ht, "cached_pages", st.cached_pages as i64);
            put_assoc_long(ht, "capacity_pages", st.capacity_pages as i64);
            put_assoc_long(ht, "swizzled_nodes", st.swizzled_nodes as i64);
            put_assoc_long(ht, "max_swizzled_nodes", st.max_swizzled_nodes as i64);
            put_assoc_long(ht, "active_connections", st.active_connections as i64);
            put_assoc_long(ht, "max_connections", st.max_connections as i64);
            put_assoc_long(ht, "total_connections", st.total_connections as i64);
            put_assoc_long(ht, "rejected_connections", st.rejected_connections as i64);
            put_assoc_long(ht, "total_queries", st.total_queries as i64);
            put_assoc_long(ht, "checkpoints_run", st.checkpoints_run as i64);
            put_assoc_long(ht, "open_databases", st.open_databases as i64);
            zval_set_array(return_value, ht);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_list_databases(
    ex: *mut zend_execute_data,
    return_value: *mut zval,
) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let dbs = WORKER.with(|w| w.borrow_mut().sessions[h.session_idx].list_databases())?;
            let outer = _zend_new_array(dbs.len() as u32);
            for db in dbs {
                let item = _zend_new_array(6);
                put_assoc_str(item, "name", &db.name);
                put_assoc_bool(item, "is_open", db.is_open);
                put_assoc_long(item, "file_bytes", db.file_bytes as i64);
                put_assoc_long(item, "wal_bytes", db.wal_bytes as i64);
                put_assoc_long(item, "table_count", db.table_count as i64);
                put_assoc_long(item, "epoch", db.epoch as i64);
                let mut zv = zval {
                    value: zend_value { arr: item },
                    u1: IS_ARRAY_EX,
                    u2: 0,
                };
                zend_hash_next_index_insert(outer, &mut zv);
            }
            zval_set_array(return_value, outer);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_client_stats(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let h = this_client(ex)?;
            let snap = WORKER.with(|w| w.borrow().sessions[h.session_idx].stats_snapshot());
            let prop_cnt = (*CE_WORKER_STATS).default_properties_count.max(1) as usize;
            let bytes =
                std::mem::size_of::<zend_object>() + (prop_cnt - 1) * std::mem::size_of::<zval>();
            let raw = _emalloc(bytes).cast::<u8>();
            ptr::write_bytes(raw, 0, bytes);
            let obj = raw.cast::<zend_object>();
            zend_object_std_init(obj, CE_WORKER_STATS);
            object_properties_init(obj, CE_WORKER_STATS);
            (*obj).handlers = ptr::addr_of!(std_object_handlers);

            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"queries".as_ptr(),
                7,
                snap.queries as i64,
            );
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"planHits".as_ptr(),
                8,
                snap.plan_hits as i64,
            );
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"planMisses".as_ptr(),
                10,
                snap.plan_misses as i64,
            );
            zend_update_property_double(
                CE_WORKER_STATS,
                obj,
                c"hitRatio".as_ptr(),
                8,
                snap.hit_ratio,
            );
            zend_update_property_double(CE_WORKER_STATS, obj, c"meanUs".as_ptr(), 6, snap.mean_us);
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"p50Us".as_ptr(),
                5,
                snap.p50_us as i64,
            );
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"p95Us".as_ptr(),
                5,
                snap.p95_us as i64,
            );
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"p99Us".as_ptr(),
                5,
                snap.p99_us as i64,
            );
            zend_update_property_double(CE_WORKER_STATS, obj, c"maxUs".as_ptr(), 5, snap.max_us);
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"bytesSent".as_ptr(),
                9,
                snap.bytes_sent as i64,
            );
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"bytesReceived".as_ptr(),
                13,
                snap.bytes_received as i64,
            );
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"reconnects".as_ptr(),
                10,
                snap.reconnects as i64,
            );
            zend_update_property_long(
                CE_WORKER_STATS,
                obj,
                c"rshutdownResets".as_ptr(),
                15,
                snap.rshutdown_resets as i64,
            );

            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

// ======================================================================
// `DinkyDb\Plan` Methods
// ======================================================================

unsafe extern "C" fn zif_plan_query(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            let (pos, named) = extract_sql_params(ex, 1)?;
            let shape = PhpRowShape::from_i64(arg_as_i64(ex, 2, 0, "shape")?);
            let morsel = WORKER.with(|w| {
                match w.borrow_mut().sessions[p.session_idx]
                    .query_morsel(&p.raw_sql, &pos, &named)?
                {
                    MorselOutcome::Morsel(m) => Ok(m),
                    MorselOutcome::Affected(_) => Ok(ColumnarMorsel {
                        columns: Vec::new(),
                        row_count: 0,
                        lanes: Vec::new(),
                    }),
                }
            })?;
            build_cursor_zval(morsel, shape, return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_plan_all(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            let (pos, named) = extract_sql_params(ex, 1)?;
            let shape = PhpRowShape::from_i64(arg_as_i64(ex, 2, 0, "shape")?);
            let arr = WORKER.with(|w| -> Result<*mut zend_array, WireClientError> {
                let mut state = w.borrow_mut();
                match state.sessions[p.session_idx].query_morsel(&p.raw_sql, &pos, &named)? {
                    MorselOutcome::Morsel(m) => {
                        Ok(materialize_morsel_all(&m, shape, &mut state.interned_cols))
                    }
                    MorselOutcome::Affected(_) => Ok(_zend_new_array_0()),
                }
            })?;
            zval_set_array(return_value, arr);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_plan_row(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            let (pos, named) = extract_sql_params(ex, 1)?;
            let shape = PhpRowShape::from_i64(arg_as_i64(ex, 2, 0, "shape")?);
            let out = WORKER.with(|w| {
                w.borrow_mut().sessions[p.session_idx].query_morsel(&p.raw_sql, &pos, &named)
            })?;
            if let MorselOutcome::Morsel(m) = out {
                if m.row_count > 0 {
                    let rows = m.to_rows().unwrap_or_default();
                    if let Some(first) = rows.first() {
                        materialize_single_row(&m.columns, first, shape, return_value);
                        return Ok(());
                    }
                }
            }
            zval_set_null(return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_plan_value(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            let (pos, named) = extract_sql_params(ex, 1)?;
            let opt = WORKER.with(|w| {
                w.borrow_mut().sessions[p.session_idx].query_scalar(&p.raw_sql, &pos, &named)
            })?;
            match opt {
                Some(val) => value_into_zval(return_value, &val),
                None => {
                    if call_num_args(ex) >= 2 {
                        let def = zval_deref(call_arg(ex, 2));
                        copy_zval_addref(return_value, def);
                    } else {
                        zval_set_null(return_value);
                    }
                }
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_plan_column(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            let (pos, named) = extract_sql_params(ex, 1)?;
            let col_idx = arg_as_i64(ex, 2, 0, "columnIndex")?.max(0) as usize;
            let out = WORKER.with(|w| {
                w.borrow_mut().sessions[p.session_idx].query_morsel(&p.raw_sql, &pos, &named)
            })?;
            match out {
                MorselOutcome::Morsel(m) if m.row_count > 0 && col_idx < m.columns.len() => {
                    zval_set_array(return_value, materialize_single_column(&m, col_idx));
                }
                _ => zval_set_array(return_value, _zend_new_array_0()),
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_plan_execute(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            let (pos, named) = extract_sql_params(ex, 1)?;
            let out = WORKER.with(|w| {
                w.borrow_mut().sessions[p.session_idx].execute_write(&p.raw_sql, &pos, &named)
            })?;
            build_write_receipt_zval(out, return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_plan_sql(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            zval_set_bytes(return_value, p.raw_sql.as_bytes());
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_plan_param_count(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let p = this_plan(ex)?;
            zval_set_long(return_value, p.param_count as i64);
            Ok(())
        });
    }
}

// ======================================================================
// `DinkyDb\Cursor` Methods (`\Iterator` + `\Countable`)
// ======================================================================

unsafe extern "C" fn zif_cursor_all(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let obj = (*ex).This.value.obj;
            let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
            let cur = w.inner.as_mut().expect("Cursor initialized");
            let shape =
                if call_num_args(ex) >= 1 && zval_type(zval_deref(call_arg(ex, 1))) != IS_NULL {
                    PhpRowShape::from_i64(arg_as_i64(ex, 1, cur.shape as i64, "shape")?)
                } else {
                    cur.shape
                };
            let arr = if cur.pos == 0 {
                cur.pos = cur.morsel.row_count as usize;
                WORKER.with(|ws| {
                    let mut st = ws.borrow_mut();
                    materialize_morsel_all(&cur.morsel, shape, &mut st.interned_cols)
                })
            } else {
                let cols = cur.morsel.columns.clone();
                let start = cur.pos;
                let rows = cur.ensure_rows();
                let slice = if start < rows.len() {
                    &rows[start..]
                } else {
                    &[]
                };
                let out = _zend_new_array(slice.len() as u32);
                for r in slice {
                    let mut rzv = zval {
                        value: zend_value { lval: 0 },
                        u1: u32::from(IS_NULL),
                        u2: 0,
                    };
                    materialize_single_row(&cols, r, shape, &mut rzv);
                    zend_hash_next_index_insert(out, &mut rzv);
                }
                cur.pos = cur.morsel.row_count as usize;
                out
            };
            zval_set_array(return_value, arr);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_cursor_next_row(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let obj = (*ex).This.value.obj;
            let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
            let cur = w.inner.as_mut().expect("Cursor initialized");
            let shape =
                if call_num_args(ex) >= 1 && zval_type(zval_deref(call_arg(ex, 1))) != IS_NULL {
                    PhpRowShape::from_i64(arg_as_i64(ex, 1, cur.shape as i64, "shape")?)
                } else {
                    cur.shape
                };
            if cur.pos >= cur.morsel.row_count as usize {
                zval_set_null(return_value);
                return Ok(());
            }
            let idx = cur.pos;
            cur.pos += 1;
            let cols = cur.morsel.columns.clone();
            let rows = cur.ensure_rows();
            if let Some(r) = rows.get(idx) {
                materialize_single_row(&cols, r, shape, return_value);
            } else {
                zval_set_null(return_value);
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_cursor_column(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let col_idx = arg_as_i64(ex, 1, 0, "columnIndex")?.max(0) as usize;
            let obj = (*ex).This.value.obj;
            let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
            let cur = w.inner.as_mut().expect("Cursor initialized");
            cur.pos = cur.morsel.row_count as usize;
            if cur.morsel.row_count > 0 && col_idx < cur.morsel.columns.len() {
                zval_set_array(
                    return_value,
                    materialize_single_column(&cur.morsel, col_idx),
                );
            } else {
                zval_set_array(return_value, _zend_new_array_0());
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_cursor_columns(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let obj = (*ex).This.value.obj;
            let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
            let cur = w.inner.as_ref().expect("Cursor initialized");
            let ht = _zend_new_array(cur.morsel.columns.len() as u32);
            for col in &cur.morsel.columns {
                let mut zv = zval {
                    value: zend_value { lval: 0 },
                    u1: u32::from(IS_NULL),
                    u2: 0,
                };
                zval_set_bytes(&mut zv, col.as_bytes());
                zend_hash_next_index_insert(ht, &mut zv);
            }
            zval_set_array(return_value, ht);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_cursor_count(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Countable::count`).
    unsafe {
        let obj = (*ex).This.value.obj;
        let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
        let n = w
            .inner
            .as_ref()
            .map(|c| c.morsel.row_count as i64)
            .unwrap_or(0);
        zval_set_long(return_value, n);
    }
}

unsafe extern "C" fn zif_cursor_current(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Iterator::current`).
    unsafe {
        ffi_guard(return_value, || {
            let obj = (*ex).This.value.obj;
            let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
            let cur = w.inner.as_mut().expect("Cursor initialized");
            let idx = cur.pos;
            let shape = cur.shape;
            let cols = cur.morsel.columns.clone();
            let rows = cur.ensure_rows();
            if let Some(r) = rows.get(idx) {
                materialize_single_row(&cols, r, shape, return_value);
            } else {
                zval_set_null(return_value);
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_cursor_key(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Iterator::key`).
    unsafe {
        let obj = (*ex).This.value.obj;
        let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
        let pos = w.inner.as_ref().map(|c| c.pos as i64).unwrap_or(0);
        zval_set_long(return_value, pos);
    }
}

unsafe extern "C" fn zif_cursor_next(ex: *mut zend_execute_data, _return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Iterator::next`).
    unsafe {
        let obj = (*ex).This.value.obj;
        let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
        if let Some(ref mut cur) = w.inner {
            cur.pos = cur.pos.saturating_add(1);
        }
    }
}

unsafe extern "C" fn zif_cursor_rewind(ex: *mut zend_execute_data, _return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Iterator::rewind`).
    unsafe {
        let obj = (*ex).This.value.obj;
        let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
        if let Some(ref mut cur) = w.inner {
            cur.pos = 0;
        }
    }
}

unsafe extern "C" fn zif_cursor_valid(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Iterator::valid`).
    unsafe {
        let obj = (*ex).This.value.obj;
        let w = CustomObject::<CursorHandle>::from_zend_obj(obj);
        let ok = w
            .inner
            .as_ref()
            .map(|c| c.pos < c.morsel.row_count as usize)
            .unwrap_or(false);
        zval_set_bool(return_value, ok);
    }
}

// ======================================================================
// `DinkyDb\Error`, `WorkerStats`, `Vector`, `Decimal`, `JsonDoc` Methods
// ======================================================================

unsafe extern "C" fn zif_error_sql_state(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Error`.
    unsafe {
        let obj = (*ex).This.value.obj;
        let mut rv = zval {
            value: zend_value { lval: 0 },
            u1: u32::from(IS_UNDEF),
            u2: 0,
        };
        let prop = zend_read_property(CE_ERROR, obj, c"sqlState".as_ptr(), 8, true, &mut rv);
        if !prop.is_null() && zval_type(zval_deref(prop)) == IS_STRING {
            copy_zval_addref(return_value, zval_deref(prop));
        } else {
            zval_set_bytes(return_value, b"HY000");
        }
    }
}

unsafe extern "C" fn zif_worker_stats_to_array(
    ex: *mut zend_execute_data,
    return_value: *mut zval,
) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\WorkerStats`.
    unsafe {
        let obj = (*ex).This.value.obj;
        let ht = _zend_new_array(16);
        for key in [
            c"queries",
            c"planHits",
            c"planMisses",
            c"hitRatio",
            c"meanUs",
            c"p50Us",
            c"p95Us",
            c"p99Us",
            c"maxUs",
            c"bytesSent",
            c"bytesReceived",
            c"reconnects",
            c"rshutdownResets",
        ] {
            let bytes = key.to_bytes();
            let mut rv = zval {
                value: zend_value { lval: 0 },
                u1: u32::from(IS_UNDEF),
                u2: 0,
            };
            let p = zend_read_property(
                CE_WORKER_STATS,
                obj,
                key.as_ptr(),
                bytes.len(),
                true,
                &mut rv,
            );
            if !p.is_null() {
                let mut dup = zval {
                    value: zend_value { lval: 0 },
                    u1: u32::from(IS_NULL),
                    u2: 0,
                };
                copy_zval_addref(&mut dup, zval_deref(p));
                zend_hash_str_update(ht, key.as_ptr(), bytes.len(), &mut dup);
            }
        }
        zval_set_array(return_value, ht);
    }
}

unsafe extern "C" fn zif_vector_from_array(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend static method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            if call_num_args(ex) < 1 {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "Vector::fromArray() requires $floats array",
                ));
            }
            let zv = zval_deref(call_arg(ex, 1));
            if zval_type(zv) != IS_ARRAY {
                return Err(WireClientError::new(
                    ErrorKind::Syntax,
                    "22023",
                    "$floats must be an array",
                ));
            }
            let ht = (*zv).value.arr;
            let used = (*ht).nNumUsed as usize;
            let is_packed = ((*ht).u_flags & HASH_FLAG_PACKED) != 0;
            let mut lanes = Vec::with_capacity(used);
            if used > 0 && ((*ht).u_flags & HASH_FLAG_UNINITIALIZED) == 0 {
                if is_packed {
                    let zvals = (*ht).arData.cast::<zval>();
                    for i in 0..used {
                        let item = zval_deref(zvals.add(i));
                        match zval_type(item) {
                            IS_DOUBLE => lanes.push((*item).value.dval as f32),
                            IS_LONG => lanes.push((*item).value.lval as f32),
                            IS_UNDEF => {}
                            _ => {
                                return Err(WireClientError::new(
                                    ErrorKind::Syntax,
                                    "22023",
                                    "Vector elements must be numeric",
                                ))
                            }
                        }
                    }
                } else {
                    let buckets = (*ht).arData;
                    for i in 0..used {
                        let b = buckets.add(i);
                        let item = zval_deref(ptr::addr_of_mut!((*b).val));
                        match zval_type(item) {
                            IS_DOUBLE => lanes.push((*item).value.dval as f32),
                            IS_LONG => lanes.push((*item).value.lval as f32),
                            IS_UNDEF => {}
                            _ => {
                                return Err(WireClientError::new(
                                    ErrorKind::Syntax,
                                    "22023",
                                    "Vector elements must be numeric",
                                ))
                            }
                        }
                    }
                }
            }
            let vec = VectorF32::from_vec(lanes)?;
            let obj =
                CustomObject::<VectorF32>::alloc(CE_VECTOR, ptr::addr_of!(HANDLERS_VECTOR), vec);
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_vector_from_packed(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend static method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let bytes = arg_as_bytes(ex, 1, "littleEndianBytes")?;
            let vec = VectorF32::from_le_bytes(bytes)?;
            let obj =
                CustomObject::<VectorF32>::alloc(CE_VECTOR, ptr::addr_of!(HANDLERS_VECTOR), vec);
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_vector_dimension(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Vector`.
    unsafe {
        let w = CustomObject::<VectorF32>::from_zend_obj((*ex).This.value.obj);
        let d = w.inner.as_ref().map(|v| v.dimension() as i64).unwrap_or(0);
        zval_set_long(return_value, d);
    }
}

unsafe extern "C" fn zif_vector_to_packed(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Vector`.
    unsafe {
        let w = CustomObject::<VectorF32>::from_zend_obj((*ex).This.value.obj);
        let bytes = w
            .inner
            .as_ref()
            .map(|v| v.to_le_bytes())
            .unwrap_or_default();
        zval_set_bytes(return_value, &bytes);
    }
}

unsafe extern "C" fn zif_vector_to_array(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Vector`.
    unsafe {
        let w = CustomObject::<VectorF32>::from_zend_obj((*ex).This.value.obj);
        let slice = w.inner.as_ref().map(|v| v.as_slice()).unwrap_or(&[]);
        let ht = _zend_new_array(slice.len() as u32);
        zend_hash_real_init_packed(ht);
        let dst = (*ht).arData.cast::<zval>();
        for (i, &f) in slice.iter().enumerate() {
            let zv = dst.add(i);
            zval_set_double(zv, f64::from(f));
            (*zv).u2 = 0;
        }
        (*ht).nNumUsed = slice.len() as u32;
        (*ht).nNumOfElements = slice.len() as u32;
        (*ht).nInternalPointer = 0;
        (*ht).nNextFreeElement = slice.len() as i64;
        zval_set_array(return_value, ht);
    }
}

unsafe extern "C" fn zif_vector_cosine(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Vector`.
    unsafe {
        ffi_guard(return_value, || {
            let other = extract_other_custom::<VectorF32>(ex, 1, CE_VECTOR, "DinkyDb\\Vector")?;
            let w = CustomObject::<VectorF32>::from_zend_obj((*ex).This.value.obj);
            let me = w.inner.as_ref().expect("Vector");
            zval_set_double(return_value, me.cosine_similarity(&other)?);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_vector_l2(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Vector`.
    unsafe {
        ffi_guard(return_value, || {
            let other = extract_other_custom::<VectorF32>(ex, 1, CE_VECTOR, "DinkyDb\\Vector")?;
            let w = CustomObject::<VectorF32>::from_zend_obj((*ex).This.value.obj);
            let me = w.inner.as_ref().expect("Vector");
            zval_set_double(return_value, me.l2_distance(&other)?);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_decimal_parse(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend static method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let s = arg_as_string(ex, 1, "exact")?;
            let dec = DecimalVal::parse(&s)?;
            let obj =
                CustomObject::<DecimalVal>::alloc(CE_DECIMAL, ptr::addr_of!(HANDLERS_DECIMAL), dec);
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_decimal_add(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Decimal`.
    unsafe {
        ffi_guard(return_value, || {
            let other = extract_other_custom::<DecimalVal>(ex, 1, CE_DECIMAL, "DinkyDb\\Decimal")?;
            let me = *CustomObject::<DecimalVal>::from_zend_obj((*ex).This.value.obj)
                .inner
                .as_ref()
                .expect("Decimal");
            let res = me.checked_add(other)?;
            let obj =
                CustomObject::<DecimalVal>::alloc(CE_DECIMAL, ptr::addr_of!(HANDLERS_DECIMAL), res);
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_decimal_sub(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Decimal`.
    unsafe {
        ffi_guard(return_value, || {
            let other = extract_other_custom::<DecimalVal>(ex, 1, CE_DECIMAL, "DinkyDb\\Decimal")?;
            let me = *CustomObject::<DecimalVal>::from_zend_obj((*ex).This.value.obj)
                .inner
                .as_ref()
                .expect("Decimal");
            let res = me.checked_sub(other)?;
            let obj =
                CustomObject::<DecimalVal>::alloc(CE_DECIMAL, ptr::addr_of!(HANDLERS_DECIMAL), res);
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_decimal_mul(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Decimal`.
    unsafe {
        ffi_guard(return_value, || {
            let other = extract_other_custom::<DecimalVal>(ex, 1, CE_DECIMAL, "DinkyDb\\Decimal")?;
            let scale_arg = arg_as_i64(ex, 2, -1, "roundScale")?;
            let opt_scale = (scale_arg >= 0).then(|| scale_arg.min(38) as u8);
            let me = *CustomObject::<DecimalVal>::from_zend_obj((*ex).This.value.obj)
                .inner
                .as_ref()
                .expect("Decimal");
            let res = me.mul(other, opt_scale)?;
            let obj =
                CustomObject::<DecimalVal>::alloc(CE_DECIMAL, ptr::addr_of!(HANDLERS_DECIMAL), res);
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_decimal_format(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Decimal`.
    unsafe {
        ffi_guard(return_value, || {
            let scale_arg = arg_as_i64(ex, 1, -1, "scale")?;
            let opt_scale = (scale_arg >= 0).then(|| scale_arg.min(38) as u8);
            let me = *CustomObject::<DecimalVal>::from_zend_obj((*ex).This.value.obj)
                .inner
                .as_ref()
                .expect("Decimal");
            let formatted = me.format_scaled(opt_scale)?;
            zval_set_bytes(return_value, formatted.as_bytes());
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_decimal_scale(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\Decimal`.
    unsafe {
        let me = *CustomObject::<DecimalVal>::from_zend_obj((*ex).This.value.obj)
            .inner
            .as_ref()
            .expect("Decimal");
        zval_set_long(return_value, i64::from(me.scale));
    }
}

unsafe extern "C" fn zif_decimal_to_string(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Stringable::__toString`).
    unsafe {
        let me = *CustomObject::<DecimalVal>::from_zend_obj((*ex).This.value.obj)
            .inner
            .as_ref()
            .expect("Decimal");
        let s = format_decimal(me.mantissa, me.scale);
        zval_set_bytes(return_value, s.as_bytes());
    }
}

unsafe extern "C" fn zif_jsondoc_parse(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend static method handler entrypoint.
    unsafe {
        ffi_guard(return_value, || {
            let raw = arg_as_string(ex, 1, "json")?;
            let doc = JsonTapeDoc::parse(raw)?;
            let obj = CustomObject::<JsonTapeDoc>::alloc(
                CE_JSON_DOC,
                ptr::addr_of!(HANDLERS_JSON_DOC),
                doc,
            );
            zval_set_object(return_value, obj);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_jsondoc_at(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\JsonDoc`.
    unsafe {
        ffi_guard(return_value, || {
            let ptr_str = arg_as_string(ex, 1, "pointer")?;
            let w = CustomObject::<JsonTapeDoc>::from_zend_obj((*ex).This.value.obj);
            let doc = w.inner.as_ref().expect("JsonDoc");
            match doc.at_pointer(&ptr_str)? {
                None => zval_set_null(return_value),
                Some(ext) => json_extracted_into_zval(&ext, return_value),
            }
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_jsondoc_select(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\JsonDoc`.
    unsafe {
        ffi_guard(return_value, || {
            let path = arg_as_string(ex, 1, "jsonPath")?;
            let w = CustomObject::<JsonTapeDoc>::from_zend_obj((*ex).This.value.obj);
            let doc = w.inner.as_ref().expect("JsonDoc");
            let items = doc.select_path(&path)?;
            let ht = _zend_new_array(items.len() as u32);
            for item in &items {
                let mut zv = zval {
                    value: zend_value { lval: 0 },
                    u1: u32::from(IS_NULL),
                    u2: 0,
                };
                json_extracted_into_zval(item, &mut zv);
                zend_hash_next_index_insert(ht, &mut zv);
            }
            zval_set_array(return_value, ht);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_jsondoc_to_jcs(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\JsonDoc`.
    unsafe {
        ffi_guard(return_value, || {
            let w = CustomObject::<JsonTapeDoc>::from_zend_obj((*ex).This.value.obj);
            let doc = w.inner.as_ref().expect("JsonDoc");
            let jcs = doc.to_canonical_jcs()?;
            zval_set_bytes(return_value, jcs.as_bytes());
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_jsondoc_to_array(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint on `DinkyDb\JsonDoc`.
    unsafe {
        ffi_guard(return_value, || {
            let w = CustomObject::<JsonTapeDoc>::from_zend_obj((*ex).This.value.obj);
            let doc = w.inner.as_ref().expect("JsonDoc");
            let tree = doc.to_tree()?;
            json_node_into_zval(&tree, return_value);
            Ok(())
        });
    }
}

unsafe extern "C" fn zif_jsondoc_to_string(ex: *mut zend_execute_data, return_value: *mut zval) {
    // SAFETY: Zend method handler entrypoint (`Stringable::__toString`).
    unsafe {
        let w = CustomObject::<JsonTapeDoc>::from_zend_obj((*ex).This.value.obj);
        let s = w.inner.as_ref().map(|d| d.as_str()).unwrap_or("null");
        zval_set_bytes(return_value, s.as_bytes());
    }
}

// ======================================================================
// Shared Internal Helpers
// ======================================================================

// SAFETY: Caller passes valid `execute_data` and registered `expected_ce` for `CustomObject<T>`.
unsafe fn extract_other_custom<T: Clone>(
    ex: *mut zend_execute_data,
    idx_1: usize,
    expected_ce: *mut zend_class_entry,
    label: &str,
) -> Result<T, WireClientError> {
    // SAFETY: Verifies `zval_type == IS_OBJECT` and exact `ce == expected_ce` before `from_zend_obj`.
    unsafe {
        if call_num_args(ex) < idx_1 {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "22023",
                format!("missing required {label} argument"),
            ));
        }
        let zv = zval_deref(call_arg(ex, idx_1));
        if zval_type(zv) != IS_OBJECT || (*(*zv).value.obj).ce != expected_ce {
            return Err(WireClientError::new(
                ErrorKind::Syntax,
                "22023",
                format!("expected instance of {label}"),
            ));
        }
        let w = CustomObject::<T>::from_zend_obj((*zv).value.obj);
        w.inner
            .clone()
            .ok_or_else(|| WireClientError::new(ErrorKind::Syntax, "HY000", "uninitialized object"))
    }
}

// SAFETY: Caller passes writable `zv` inside an active PHP request.
unsafe fn json_node_into_zval(node: &JsonNode, zv: *mut zval) {
    // SAFETY: Recursively populates `zv` with request-allocated Zend arrays and strings.
    unsafe {
        match node {
            JsonNode::Null => zval_set_null(zv),
            JsonNode::Bool(b) => zval_set_bool(zv, *b),
            JsonNode::Int(i) => zval_set_long(zv, *i),
            JsonNode::Float(f) => zval_set_double(zv, *f),
            JsonNode::Str(s) => zval_set_bytes(zv, s.as_bytes()),
            JsonNode::Array(items) => {
                let ht = _zend_new_array(items.len() as u32);
                for item in items {
                    let mut child = zval {
                        value: zend_value { lval: 0 },
                        u1: u32::from(IS_NULL),
                        u2: 0,
                    };
                    json_node_into_zval(item, &mut child);
                    zend_hash_next_index_insert(ht, &mut child);
                }
                zval_set_array(zv, ht);
            }
            JsonNode::Object(entries) => {
                let ht = _zend_new_array(entries.len() as u32);
                for (k, v) in entries {
                    let mut child = zval {
                        value: zend_value { lval: 0 },
                        u1: u32::from(IS_NULL),
                        u2: 0,
                    };
                    json_node_into_zval(v, &mut child);
                    zend_hash_str_update(ht, k.as_ptr().cast::<c_char>(), k.len(), &mut child);
                }
                zval_set_array(zv, ht);
            }
        }
    }
}

// SAFETY: Caller passes writable `zv` inside an active PHP request.
unsafe fn json_extracted_into_zval(ext: &JsonExtracted, zv: *mut zval) {
    // SAFETY: Delegates scalar/tree conversion into valid `zv`.
    unsafe {
        match ext {
            JsonExtracted::Null => zval_set_null(zv),
            JsonExtracted::Bool(b) => zval_set_bool(zv, *b),
            JsonExtracted::Int(i) => zval_set_long(zv, *i),
            JsonExtracted::Float(f) => zval_set_double(zv, *f),
            JsonExtracted::Str(s) => zval_set_bytes(zv, s.as_bytes()),
            JsonExtracted::Node(node) => json_node_into_zval(node, zv),
        }
    }
}

// SAFETY: Caller passes valid `dst` and `src` `zval` pointers.
unsafe fn copy_zval_addref(dst: *mut zval, src: *const zval) {
    // SAFETY: Bit-copies `zval` and increments refcount for refcounted non-interned heap payloads.
    unsafe {
        *dst = *src;
        let ty = zval_type(src);
        match ty {
            IS_STRING => {
                let s = (*src).value.str_;
                if ((*s).gc.type_info & IS_STR_INTERNED) == 0 {
                    (*s).gc.refcount += 1;
                }
            }
            IS_ARRAY => {
                let a = (*src).value.arr;
                (*a).gc.refcount += 1;
            }
            IS_OBJECT => {
                let o = (*src).value.obj;
                (*o).gc.refcount += 1;
            }
            _ => {}
        }
    }
}

// SAFETY: Caller invokes inside an active PHP request with `col_idx < morsel.columns.len()`.
unsafe fn materialize_single_column(morsel: &ColumnarMorsel, col_idx: usize) -> *mut zend_array {
    // SAFETY: Allocates packed Zend array of length `morsel.row_count` and populates each slot.
    unsafe {
        let n = morsel.row_count as usize;
        let ht = _zend_new_array(n as u32);
        zend_hash_real_init_packed(ht);
        let dst = (*ht).arData.cast::<zval>();
        for i in 0..n {
            let zv = dst.add(i);
            zval_set_null(zv);
            (*zv).u2 = 0;
        }
        (*ht).nNumUsed = n as u32;
        (*ht).nNumOfElements = n as u32;
        (*ht).nInternalPointer = 0;
        (*ht).nNextFreeElement = n as i64;

        let rows = morsel.to_rows().unwrap_or_default();
        for (ri, r) in rows.iter().enumerate() {
            if let Some(val) = r.get(col_idx) {
                value_into_zval(dst.add(ri), val);
            }
        }
        ht
    }
}

// SAFETY: Caller passes a valid initialized `zend_array` inside an active PHP request.
unsafe fn put_assoc_str(ht: *mut zend_array, key: &str, val: &str) {
    // SAFETY: Inserts UTF-8 string value under `key`.
    unsafe {
        let mut zv = zval {
            value: zend_value { lval: 0 },
            u1: u32::from(IS_NULL),
            u2: 0,
        };
        zval_set_bytes(&mut zv, val.as_bytes());
        zend_hash_str_update(ht, key.as_ptr().cast::<c_char>(), key.len(), &mut zv);
    }
}

// SAFETY: Caller passes a valid initialized `zend_array` inside an active PHP request.
unsafe fn put_assoc_long(ht: *mut zend_array, key: &str, val: i64) {
    // SAFETY: Inserts integer value under `key`.
    unsafe {
        let mut zv = zval {
            value: zend_value { lval: val },
            u1: u32::from(IS_LONG),
            u2: 0,
        };
        zend_hash_str_update(ht, key.as_ptr().cast::<c_char>(), key.len(), &mut zv);
    }
}

// SAFETY: Caller passes a valid initialized `zend_array` inside an active PHP request.
unsafe fn put_assoc_bool(ht: *mut zend_array, key: &str, val: bool) {
    // SAFETY: Inserts boolean value under `key`.
    unsafe {
        let mut zv = zval {
            value: zend_value { lval: 0 },
            u1: u32::from(if val { IS_TRUE } else { IS_FALSE }),
            u2: 0,
        };
        zend_hash_str_update(ht, key.as_ptr().cast::<c_char>(), key.len(), &mut zv);
    }
}

// ======================================================================
// Zend `arg_info` & `zend_function_entry` Tables
// ======================================================================

const fn arg_hdr(req_args: usize, ret_mask: u32) -> zend_internal_arg_info {
    zend_internal_arg_info {
        name: req_args as *const c_char,
        type_: zend_type {
            ptr: ptr::null(),
            type_mask: ret_mask,
            _pad: 0,
        },
        default_value: ptr::null(),
    }
}

const fn arg_item(name: &'static CStr, mask: u32) -> zend_internal_arg_info {
    zend_internal_arg_info {
        name: name.as_ptr(),
        type_: zend_type {
            ptr: ptr::null(),
            type_mask: mask,
            _pad: 0,
        },
        default_value: ptr::null(),
    }
}

const fn fn_entry(
    name: &'static CStr,
    handler: zif_handler,
    args: &'static [zend_internal_arg_info],
    flags: u32,
) -> zend_function_entry {
    zend_function_entry {
        fname: name.as_ptr(),
        handler,
        arg_info: args.as_ptr(),
        num_args: (args.len() - 1) as u32,
        flags,
        frameless_function_infos: ptr::null(),
        doc_comment: ptr::null(),
    }
}

const FN_END: zend_function_entry = zend_function_entry {
    fname: ptr::null(),
    handler: None,
    arg_info: ptr::null(),
    num_args: 0,
    flags: 0,
    frameless_function_infos: ptr::null(),
    doc_comment: ptr::null(),
};

static AI_VOID_0: [zend_internal_arg_info; 1] = [arg_hdr(0, MAY_BE_VOID)];
static AI_INT_0: [zend_internal_arg_info; 1] = [arg_hdr(0, MAY_BE_LONG)];
static AI_STR_0: [zend_internal_arg_info; 1] = [arg_hdr(0, MAY_BE_STRING)];
static AI_BOOL_0: [zend_internal_arg_info; 1] = [arg_hdr(0, MAY_BE_BOOL)];
static AI_ARR_0: [zend_internal_arg_info; 1] = [arg_hdr(0, MAY_BE_ARRAY)];
static AI_ANY_0: [zend_internal_arg_info; 1] = [arg_hdr(0, MAY_BE_ANY)];
static AI_OBJ_0: [zend_internal_arg_info; 1] = [arg_hdr(0, MAY_BE_OBJECT)];

static AI_UNIX: [zend_internal_arg_info; 4] = [
    arg_hdr(1, MAY_BE_OBJECT),
    arg_item(c"database", MAY_BE_STRING),
    arg_item(c"socketPath", MAY_BE_STRING | MAY_BE_NULL),
    arg_item(c"timeoutMs", MAY_BE_LONG),
];
static AI_TCP: [zend_internal_arg_info; 6] = [
    arg_hdr(1, MAY_BE_OBJECT),
    arg_item(c"database", MAY_BE_STRING),
    arg_item(c"host", MAY_BE_STRING | MAY_BE_NULL),
    arg_item(c"port", MAY_BE_LONG),
    arg_item(c"token", MAY_BE_STRING | MAY_BE_NULL),
    arg_item(c"timeoutMs", MAY_BE_LONG),
];
static AI_USE_DB: [zend_internal_arg_info; 2] = [
    arg_hdr(1, MAY_BE_VOID),
    arg_item(c"database", MAY_BE_STRING),
];
static AI_QUERY_3: [zend_internal_arg_info; 4] = [
    arg_hdr(1, MAY_BE_OBJECT),
    arg_item(c"sql", MAY_BE_STRING),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"shape", MAY_BE_ANY),
];
static AI_ALL_3: [zend_internal_arg_info; 4] = [
    arg_hdr(1, MAY_BE_ARRAY),
    arg_item(c"sql", MAY_BE_STRING),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"shape", MAY_BE_ANY),
];
static AI_ROW_3: [zend_internal_arg_info; 4] = [
    arg_hdr(1, MAY_BE_ARRAY | MAY_BE_NULL),
    arg_item(c"sql", MAY_BE_STRING),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"shape", MAY_BE_ANY),
];
static AI_VAL_3: [zend_internal_arg_info; 4] = [
    arg_hdr(1, MAY_BE_ANY),
    arg_item(c"sql", MAY_BE_STRING),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"default", MAY_BE_ANY),
];
static AI_COL_3: [zend_internal_arg_info; 4] = [
    arg_hdr(1, MAY_BE_ARRAY),
    arg_item(c"sql", MAY_BE_STRING),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"columnIndex", MAY_BE_LONG),
];
static AI_EXEC_2: [zend_internal_arg_info; 3] = [
    arg_hdr(1, MAY_BE_OBJECT),
    arg_item(c"sql", MAY_BE_STRING),
    arg_item(c"params", MAY_BE_ARRAY),
];
static AI_EXEC_AFF_2: [zend_internal_arg_info; 3] = [
    arg_hdr(1, MAY_BE_LONG),
    arg_item(c"sql", MAY_BE_STRING),
    arg_item(c"params", MAY_BE_ARRAY),
];
static AI_COMPILE_1: [zend_internal_arg_info; 2] =
    [arg_hdr(1, MAY_BE_OBJECT), arg_item(c"sql", MAY_BE_STRING)];
static AI_BEGIN_1: [zend_internal_arg_info; 2] =
    [arg_hdr(0, MAY_BE_VOID), arg_item(c"isolation", MAY_BE_ANY)];
static AI_TRANSACT_3: [zend_internal_arg_info; 4] = [
    arg_hdr(1, MAY_BE_ANY),
    arg_item(c"work", MAY_BE_CALLABLE),
    arg_item(c"isolation", MAY_BE_ANY),
    arg_item(c"conflictRetries", MAY_BE_LONG),
];
static AI_NEG_REG: [zend_internal_arg_info; 4] = [
    arg_hdr(2, MAY_BE_VOID),
    arg_item(c"tag", MAY_BE_STRING),
    arg_item(c"keys", MAY_BE_ARRAY),
    arg_item(c"epoch", MAY_BE_LONG),
];
static AI_NEG_CHECK: [zend_internal_arg_info; 4] = [
    arg_hdr(2, MAY_BE_BOOL),
    arg_item(c"tag", MAY_BE_STRING),
    arg_item(c"key", MAY_BE_STRING | MAY_BE_LONG),
    arg_item(c"epoch", MAY_BE_LONG),
];

static CLIENT_METHODS: [zend_function_entry; 21] = [
    fn_entry(
        c"unix",
        Some(zif_client_unix),
        &AI_UNIX,
        ZEND_ACC_PUBLIC | ZEND_ACC_STATIC,
    ),
    fn_entry(
        c"tcp",
        Some(zif_client_tcp),
        &AI_TCP,
        ZEND_ACC_PUBLIC | ZEND_ACC_STATIC,
    ),
    fn_entry(
        c"useDatabase",
        Some(zif_client_use_database),
        &AI_USE_DB,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"currentDatabase",
        Some(zif_client_current_database),
        &AI_STR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"query",
        Some(zif_client_query),
        &AI_QUERY_3,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(c"all", Some(zif_client_all), &AI_ALL_3, ZEND_ACC_PUBLIC),
    fn_entry(c"row", Some(zif_client_row), &AI_ROW_3, ZEND_ACC_PUBLIC),
    fn_entry(c"value", Some(zif_client_value), &AI_VAL_3, ZEND_ACC_PUBLIC),
    fn_entry(
        c"column",
        Some(zif_client_column),
        &AI_COL_3,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"execute",
        Some(zif_client_execute),
        &AI_EXEC_2,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"execAffected",
        Some(zif_client_exec_affected),
        &AI_EXEC_AFF_2,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"lastAutoId",
        Some(zif_client_last_auto_id),
        &AI_INT_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"compile",
        Some(zif_client_compile),
        &AI_COMPILE_1,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"begin",
        Some(zif_client_begin),
        &AI_BEGIN_1,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"commit",
        Some(zif_client_commit),
        &AI_VOID_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"rollback",
        Some(zif_client_rollback),
        &AI_VOID_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"inTransaction",
        Some(zif_client_in_transaction),
        &AI_BOOL_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"transact",
        Some(zif_client_transact),
        &AI_TRANSACT_3,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"registerNegativeFilter",
        Some(zif_client_register_neg_filter),
        &AI_NEG_REG,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"mightContainKey",
        Some(zif_client_might_contain_key),
        &AI_NEG_CHECK,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static AI_MAX_Q: [zend_internal_arg_info; 2] = [
    arg_hdr(1, MAY_BE_VOID),
    arg_item(c"maxQueries", MAY_BE_LONG),
];

// Additional Client telemetry & policy methods registered via extended table:
static CLIENT_ALL_METHODS: [zend_function_entry; 25] = [
    CLIENT_METHODS[0],
    CLIENT_METHODS[1],
    CLIENT_METHODS[2],
    CLIENT_METHODS[3],
    CLIENT_METHODS[4],
    CLIENT_METHODS[5],
    CLIENT_METHODS[6],
    CLIENT_METHODS[7],
    CLIENT_METHODS[8],
    CLIENT_METHODS[9],
    CLIENT_METHODS[10],
    CLIENT_METHODS[11],
    CLIENT_METHODS[12],
    CLIENT_METHODS[13],
    CLIENT_METHODS[14],
    CLIENT_METHODS[15],
    CLIENT_METHODS[16],
    CLIENT_METHODS[17],
    CLIENT_METHODS[18],
    CLIENT_METHODS[19],
    fn_entry(
        c"setMaxQueries",
        Some(zif_client_set_max_queries),
        &AI_MAX_Q,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"serverStatus",
        Some(zif_client_server_status),
        &AI_ARR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"listDatabases",
        Some(zif_client_list_databases),
        &AI_ARR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(c"stats", Some(zif_client_stats), &AI_OBJ_0, ZEND_ACC_PUBLIC),
    FN_END,
];

static AI_PLAN_Q: [zend_internal_arg_info; 3] = [
    arg_hdr(0, MAY_BE_OBJECT),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"shape", MAY_BE_ANY),
];
static AI_PLAN_ALL: [zend_internal_arg_info; 3] = [
    arg_hdr(0, MAY_BE_ARRAY),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"shape", MAY_BE_ANY),
];
static AI_PLAN_ROW: [zend_internal_arg_info; 3] = [
    arg_hdr(0, MAY_BE_ARRAY | MAY_BE_NULL),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"shape", MAY_BE_ANY),
];
static AI_PLAN_VAL: [zend_internal_arg_info; 3] = [
    arg_hdr(0, MAY_BE_ANY),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"default", MAY_BE_ANY),
];
static AI_PLAN_COL: [zend_internal_arg_info; 3] = [
    arg_hdr(0, MAY_BE_ARRAY),
    arg_item(c"params", MAY_BE_ARRAY),
    arg_item(c"columnIndex", MAY_BE_LONG),
];
static AI_PLAN_EXEC: [zend_internal_arg_info; 2] =
    [arg_hdr(0, MAY_BE_OBJECT), arg_item(c"params", MAY_BE_ARRAY)];

static PLAN_METHODS: [zend_function_entry; 9] = [
    fn_entry(c"query", Some(zif_plan_query), &AI_PLAN_Q, ZEND_ACC_PUBLIC),
    fn_entry(c"all", Some(zif_plan_all), &AI_PLAN_ALL, ZEND_ACC_PUBLIC),
    fn_entry(c"row", Some(zif_plan_row), &AI_PLAN_ROW, ZEND_ACC_PUBLIC),
    fn_entry(
        c"value",
        Some(zif_plan_value),
        &AI_PLAN_VAL,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"column",
        Some(zif_plan_column),
        &AI_PLAN_COL,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"execute",
        Some(zif_plan_execute),
        &AI_PLAN_EXEC,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(c"sql", Some(zif_plan_sql), &AI_STR_0, ZEND_ACC_PUBLIC),
    fn_entry(
        c"paramCount",
        Some(zif_plan_param_count),
        &AI_INT_0,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static AI_CUR_ALL: [zend_internal_arg_info; 2] =
    [arg_hdr(0, MAY_BE_ARRAY), arg_item(c"shape", MAY_BE_ANY)];
static AI_CUR_NEXT_ROW: [zend_internal_arg_info; 2] = [
    arg_hdr(0, MAY_BE_ARRAY | MAY_BE_NULL),
    arg_item(c"shape", MAY_BE_ANY),
];
static AI_CUR_COL: [zend_internal_arg_info; 2] = [
    arg_hdr(0, MAY_BE_ARRAY),
    arg_item(c"columnIndex", MAY_BE_LONG),
];

static CURSOR_METHODS: [zend_function_entry; 11] = [
    fn_entry(c"all", Some(zif_cursor_all), &AI_CUR_ALL, ZEND_ACC_PUBLIC),
    fn_entry(
        c"nextRow",
        Some(zif_cursor_next_row),
        &AI_CUR_NEXT_ROW,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"column",
        Some(zif_cursor_column),
        &AI_CUR_COL,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"columns",
        Some(zif_cursor_columns),
        &AI_ARR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(c"count", Some(zif_cursor_count), &AI_INT_0, ZEND_ACC_PUBLIC),
    fn_entry(
        c"current",
        Some(zif_cursor_current),
        &AI_ANY_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(c"key", Some(zif_cursor_key), &AI_ANY_0, ZEND_ACC_PUBLIC),
    fn_entry(c"next", Some(zif_cursor_next), &AI_VOID_0, ZEND_ACC_PUBLIC),
    fn_entry(
        c"rewind",
        Some(zif_cursor_rewind),
        &AI_VOID_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"valid",
        Some(zif_cursor_valid),
        &AI_BOOL_0,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static ERROR_METHODS: [zend_function_entry; 2] = [
    fn_entry(
        c"sqlState",
        Some(zif_error_sql_state),
        &AI_STR_0,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static WORKER_STATS_METHODS: [zend_function_entry; 2] = [
    fn_entry(
        c"toArray",
        Some(zif_worker_stats_to_array),
        &AI_ARR_0,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static AI_VEC_FROM_ARR: [zend_internal_arg_info; 2] =
    [arg_hdr(1, MAY_BE_OBJECT), arg_item(c"floats", MAY_BE_ARRAY)];
static AI_VEC_FROM_BIN: [zend_internal_arg_info; 2] = [
    arg_hdr(1, MAY_BE_OBJECT),
    arg_item(c"littleEndianBytes", MAY_BE_STRING),
];
static AI_VEC_OTHER: [zend_internal_arg_info; 2] =
    [arg_hdr(1, MAY_BE_DOUBLE), arg_item(c"other", MAY_BE_OBJECT)];

static VECTOR_METHODS: [zend_function_entry; 8] = [
    fn_entry(
        c"fromArray",
        Some(zif_vector_from_array),
        &AI_VEC_FROM_ARR,
        ZEND_ACC_PUBLIC | ZEND_ACC_STATIC,
    ),
    fn_entry(
        c"fromPackedF32",
        Some(zif_vector_from_packed),
        &AI_VEC_FROM_BIN,
        ZEND_ACC_PUBLIC | ZEND_ACC_STATIC,
    ),
    fn_entry(
        c"dimension",
        Some(zif_vector_dimension),
        &AI_INT_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"toPackedF32",
        Some(zif_vector_to_packed),
        &AI_STR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"toArray",
        Some(zif_vector_to_array),
        &AI_ARR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"cosineSimilarity",
        Some(zif_vector_cosine),
        &AI_VEC_OTHER,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"l2Distance",
        Some(zif_vector_l2),
        &AI_VEC_OTHER,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static AI_DEC_PARSE: [zend_internal_arg_info; 2] =
    [arg_hdr(1, MAY_BE_OBJECT), arg_item(c"exact", MAY_BE_STRING)];
static AI_DEC_OP: [zend_internal_arg_info; 2] =
    [arg_hdr(1, MAY_BE_OBJECT), arg_item(c"other", MAY_BE_OBJECT)];
static AI_DEC_MUL: [zend_internal_arg_info; 3] = [
    arg_hdr(1, MAY_BE_OBJECT),
    arg_item(c"other", MAY_BE_OBJECT),
    arg_item(c"roundScale", MAY_BE_LONG),
];
static AI_DEC_FMT: [zend_internal_arg_info; 2] =
    [arg_hdr(0, MAY_BE_STRING), arg_item(c"scale", MAY_BE_LONG)];

static DECIMAL_METHODS: [zend_function_entry; 8] = [
    fn_entry(
        c"parse",
        Some(zif_decimal_parse),
        &AI_DEC_PARSE,
        ZEND_ACC_PUBLIC | ZEND_ACC_STATIC,
    ),
    fn_entry(c"add", Some(zif_decimal_add), &AI_DEC_OP, ZEND_ACC_PUBLIC),
    fn_entry(c"sub", Some(zif_decimal_sub), &AI_DEC_OP, ZEND_ACC_PUBLIC),
    fn_entry(c"mul", Some(zif_decimal_mul), &AI_DEC_MUL, ZEND_ACC_PUBLIC),
    fn_entry(
        c"format",
        Some(zif_decimal_format),
        &AI_DEC_FMT,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"scale",
        Some(zif_decimal_scale),
        &AI_INT_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"__toString",
        Some(zif_decimal_to_string),
        &AI_STR_0,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static AI_JSON_PARSE: [zend_internal_arg_info; 2] =
    [arg_hdr(1, MAY_BE_OBJECT), arg_item(c"json", MAY_BE_STRING)];
static AI_JSON_AT: [zend_internal_arg_info; 2] =
    [arg_hdr(1, MAY_BE_ANY), arg_item(c"pointer", MAY_BE_STRING)];
static AI_JSON_SEL: [zend_internal_arg_info; 2] = [
    arg_hdr(1, MAY_BE_ARRAY),
    arg_item(c"jsonPath", MAY_BE_STRING),
];

static JSON_DOC_METHODS: [zend_function_entry; 7] = [
    fn_entry(
        c"parse",
        Some(zif_jsondoc_parse),
        &AI_JSON_PARSE,
        ZEND_ACC_PUBLIC | ZEND_ACC_STATIC,
    ),
    fn_entry(c"at", Some(zif_jsondoc_at), &AI_JSON_AT, ZEND_ACC_PUBLIC),
    fn_entry(
        c"select",
        Some(zif_jsondoc_select),
        &AI_JSON_SEL,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"toCanonicalJcs",
        Some(zif_jsondoc_to_jcs),
        &AI_STR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"toArray",
        Some(zif_jsondoc_to_array),
        &AI_ARR_0,
        ZEND_ACC_PUBLIC,
    ),
    fn_entry(
        c"__toString",
        Some(zif_jsondoc_to_string),
        &AI_STR_0,
        ZEND_ACC_PUBLIC,
    ),
    FN_END,
];

static EMPTY_METHODS: [zend_function_entry; 1] = [FN_END];

// ======================================================================
// Module Lifecycle Hooks (`MINIT`, `MSHUTDOWN`, `RINIT`, `RSHUTDOWN`, `MINFO`)
// ======================================================================

// SAFETY: Invoked exclusively during single-threaded `MINIT` class registration.
unsafe fn register_class(
    name: &[u8],
    methods: *const zend_function_entry,
    parent: *mut zend_class_entry,
    flags: u32,
    create_obj: create_object_func_t,
) -> *mut zend_class_entry {
    // SAFETY: Initializes `zend_class_entry` matching Zend's `INIT_CLASS_ENTRY_EX` and calls `zend_register_internal_class_ex`.
    unsafe {
        let mut ce: zend_class_entry = std::mem::zeroed();
        ce.type_ = ZEND_INTERNAL_CLASS as c_char;
        ce.name = (zend_string_init_interned)(name.as_ptr().cast::<c_char>(), name.len(), true);
        ce.default_object_handlers = ptr::addr_of!(std_object_handlers);
        ce.builtin_functions = methods;
        let reg = zend_register_internal_class_ex(&mut ce, parent);
        (*reg).ce_flags |= flags;
        if create_obj.is_some() {
            (*reg).create_object = create_obj;
        }
        reg
    }
}

// SAFETY: Invoked exclusively during single-threaded `MINIT` enum registration.
unsafe fn add_int_enum_case(ce: *mut zend_class_entry, name: &[u8], val: i64) {
    // SAFETY: `zend_enum_add_case` expects an interned case name `zend_string*` and `IS_LONG` `zval`.
    unsafe {
        let zname = (zend_string_init_interned)(name.as_ptr().cast::<c_char>(), name.len(), true);
        let mut zv = zval {
            value: zend_value { lval: val },
            u1: u32::from(IS_LONG),
            u2: 0,
        };
        zend_enum_add_case(ce, zname, &mut zv);
    }
}

unsafe extern "C" fn zm_startup_dinkydb(_type: c_int, _module_number: c_int) -> c_int {
    // SAFETY: Runs once in PHP master process before FPM worker fork.
    unsafe {
        // 1. Initialize custom object handler tables with exact `offset_of!(CustomObject<T>, std)`.
        HANDLERS_CLIENT = std_object_handlers;
        HANDLERS_CLIENT.offset = CustomObject::<ClientHandle>::std_offset() as c_int;
        HANDLERS_CLIENT.free_obj = Some(CustomObject::<ClientHandle>::free_obj_cb);
        HANDLERS_CLIENT.clone_obj = ptr::null();

        HANDLERS_PLAN = std_object_handlers;
        HANDLERS_PLAN.offset = CustomObject::<PlanHandle>::std_offset() as c_int;
        HANDLERS_PLAN.free_obj = Some(CustomObject::<PlanHandle>::free_obj_cb);
        HANDLERS_PLAN.clone_obj = ptr::null();

        HANDLERS_CURSOR = std_object_handlers;
        HANDLERS_CURSOR.offset = CustomObject::<CursorHandle>::std_offset() as c_int;
        HANDLERS_CURSOR.free_obj = Some(CustomObject::<CursorHandle>::free_obj_cb);
        HANDLERS_CURSOR.clone_obj = ptr::null();

        HANDLERS_VECTOR = std_object_handlers;
        HANDLERS_VECTOR.offset = CustomObject::<VectorF32>::std_offset() as c_int;
        HANDLERS_VECTOR.free_obj = Some(CustomObject::<VectorF32>::free_obj_cb);

        HANDLERS_DECIMAL = std_object_handlers;
        HANDLERS_DECIMAL.offset = CustomObject::<DecimalVal>::std_offset() as c_int;
        HANDLERS_DECIMAL.free_obj = Some(CustomObject::<DecimalVal>::free_obj_cb);

        HANDLERS_JSON_DOC = std_object_handlers;
        HANDLERS_JSON_DOC.offset = CustomObject::<JsonTapeDoc>::std_offset() as c_int;
        HANDLERS_JSON_DOC.free_obj = Some(CustomObject::<JsonTapeDoc>::free_obj_cb);

        // 2. Register native PHP 8.5 backed enums (`DinkyDb\Isolation`, `DinkyDb\RowShape`).
        CE_ISOLATION = zend_register_internal_enum(
            c"DinkyDb\\Isolation".as_ptr(),
            IS_LONG,
            EMPTY_METHODS.as_ptr(),
        );
        add_int_enum_case(CE_ISOLATION, b"Snapshot", 0);
        add_int_enum_case(CE_ISOLATION, b"Serializable", 1);

        CE_ROW_SHAPE = zend_register_internal_enum(
            c"DinkyDb\\RowShape".as_ptr(),
            IS_LONG,
            EMPTY_METHODS.as_ptr(),
        );
        add_int_enum_case(CE_ROW_SHAPE, b"Map", 0);
        add_int_enum_case(CE_ROW_SHAPE, b"Tuple", 1);
        add_int_enum_case(CE_ROW_SHAPE, b"KeyPair", 2);
        add_int_enum_case(CE_ROW_SHAPE, b"Both", 3);

        // 3. Register typed exception hierarchy (`DinkyDb\Error` + 5 subclasses).
        let base_exc = if !spl_ce_RuntimeException.is_null() {
            spl_ce_RuntimeException
        } else {
            zend_ce_exception
        };
        CE_ERROR = register_class(b"DinkyDb\\Error", ERROR_METHODS.as_ptr(), base_exc, 0, None);
        zend_declare_property_string(
            CE_ERROR,
            c"sqlState".as_ptr(),
            8,
            c"HY000".as_ptr(),
            ZEND_ACC_PROTECTED as c_int,
        );
        CE_CONNECTION_ERROR = register_class(
            b"DinkyDb\\ConnectionError",
            EMPTY_METHODS.as_ptr(),
            CE_ERROR,
            ZEND_ACC_FINAL,
            None,
        );
        CE_SYNTAX_ERROR = register_class(
            b"DinkyDb\\SyntaxError",
            EMPTY_METHODS.as_ptr(),
            CE_ERROR,
            ZEND_ACC_FINAL,
            None,
        );
        CE_CONSTRAINT_ERROR = register_class(
            b"DinkyDb\\ConstraintError",
            EMPTY_METHODS.as_ptr(),
            CE_ERROR,
            ZEND_ACC_FINAL,
            None,
        );
        CE_CONFLICT_ERROR = register_class(
            b"DinkyDb\\ConflictError",
            EMPTY_METHODS.as_ptr(),
            CE_ERROR,
            ZEND_ACC_FINAL,
            None,
        );
        CE_LIMIT_ERROR = register_class(
            b"DinkyDb\\LimitError",
            EMPTY_METHODS.as_ptr(),
            CE_ERROR,
            ZEND_ACC_FINAL,
            None,
        );

        // 4. Register core `DinkyDb\*` engine & HTAP domain classes.
        CE_CLIENT = register_class(
            b"DinkyDb\\Client",
            CLIENT_ALL_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL | ZEND_ACC_NOT_SERIALIZABLE,
            Some(create_client_obj),
        );
        CE_PLAN = register_class(
            b"DinkyDb\\Plan",
            PLAN_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL | ZEND_ACC_NOT_SERIALIZABLE,
            Some(create_plan_obj),
        );
        CE_CURSOR = register_class(
            b"DinkyDb\\Cursor",
            CURSOR_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL | ZEND_ACC_NOT_SERIALIZABLE,
            Some(create_cursor_obj),
        );
        zend_class_implements(CE_CURSOR, 2, zend_ce_iterator, zend_ce_countable);

        CE_WRITE_RECEIPT = register_class(
            b"DinkyDb\\WriteReceipt",
            EMPTY_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL,
            None,
        );
        zend_declare_property_long(
            CE_WRITE_RECEIPT,
            c"affected".as_ptr(),
            8,
            0,
            ZEND_ACC_PUBLIC as c_int,
        );
        zend_declare_property_long(
            CE_WRITE_RECEIPT,
            c"autoId".as_ptr(),
            6,
            0,
            ZEND_ACC_PUBLIC as c_int,
        );

        CE_WORKER_STATS = register_class(
            b"DinkyDb\\WorkerStats",
            WORKER_STATS_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL,
            None,
        );
        for name in [
            c"queries",
            c"planHits",
            c"planMisses",
            c"p50Us",
            c"p95Us",
            c"p99Us",
            c"bytesSent",
            c"bytesReceived",
            c"reconnects",
            c"rshutdownResets",
        ] {
            zend_declare_property_long(
                CE_WORKER_STATS,
                name.as_ptr(),
                name.to_bytes().len(),
                0,
                ZEND_ACC_PUBLIC as c_int,
            );
        }
        for name in [c"hitRatio", c"meanUs", c"maxUs"] {
            zend_declare_property_double(
                CE_WORKER_STATS,
                name.as_ptr(),
                name.to_bytes().len(),
                0.0,
                ZEND_ACC_PUBLIC as c_int,
            );
        }

        CE_VECTOR = register_class(
            b"DinkyDb\\Vector",
            VECTOR_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL,
            Some(create_vector_obj),
        );
        CE_DECIMAL = register_class(
            b"DinkyDb\\Decimal",
            DECIMAL_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL,
            Some(create_decimal_obj),
        );
        zend_class_implements(CE_DECIMAL, 1, zend_ce_stringable);

        CE_JSON_DOC = register_class(
            b"DinkyDb\\JsonDoc",
            JSON_DOC_METHODS.as_ptr(),
            ptr::null_mut(),
            ZEND_ACC_FINAL,
            Some(create_jsondoc_obj),
        );
        zend_class_implements(CE_JSON_DOC, 1, zend_ce_stringable);
    }
    SUCCESS
}

unsafe extern "C" fn zm_shutdown_dinkydb(_type: c_int, _module_number: c_int) -> c_int {
    WORKER.with(|w| w.borrow_mut().on_mshutdown());
    SUCCESS
}

unsafe extern "C" fn zm_activate_dinkydb(_type: c_int, _module_number: c_int) -> c_int {
    WORKER.with(|w| w.borrow_mut().on_rinit());
    SUCCESS
}

unsafe extern "C" fn zm_deactivate_dinkydb(_type: c_int, _module_number: c_int) -> c_int {
    WORKER.with(|w| w.borrow_mut().on_rshutdown());
    SUCCESS
}

unsafe extern "C" fn zm_info_dinkydb(_zend_module: *mut zend_module_entry) {
    // SAFETY: Standard `phpinfo()` / `php --ri dinkydb` table printer.
    unsafe {
        php_info_print_table_start();
        php_info_print_table_header(2, c"dinkydb support".as_ptr(), c"enabled".as_ptr());
        php_info_print_table_row(
            2,
            c"Extension Version".as_ptr(),
            _VERSION_CSTR.as_ptr().cast::<c_char>(),
        );
        php_info_print_table_row(
            2,
            c"Wire Protocol".as_ptr(),
            c"DNKY v2 (28-byte BLAKE3-authenticated binary frames + Columnar Dictionary Morsels)"
                .as_ptr(),
        );
        php_info_print_table_row(
            2,
            c"Default RPC Socket".as_ptr(),
            c"/run/dinkydb/dinkydb-rpc.sock (fallback 127.0.0.1:3466)".as_ptr(),
        );
        php_info_print_table_row(
            2,
            c"Native Engines".as_ptr(),
            c"dinkydb-math (W-TinyLFU + BinaryFuse8 + SplitMix64), dinkydb-sec (BLAKE3), dinkydb-net (CIDR guard), dinkydb-json-tape (SIMD Tape + JCS), Linux memfd zero-copy"
                .as_ptr(),
        );
        php_info_print_table_end();
    }
}

// Must be `static mut` so ELF places `MODULE_ENTRY` in writable `.data` (not `.rodata`),
// because Zend Engine mutates `handle`, `module_number`, `type`, and `module_started` at `dlopen`!
static mut MODULE_ENTRY: zend_module_entry = zend_module_entry {
    size: std::mem::size_of::<zend_module_entry>() as u16,
    _pad0: 0,
    zend_api: ZEND_MODULE_API_NO,
    zend_debug: 0,
    zts: 0,
    _pad1: [0; 6],
    ini_entry: ptr::null(),
    deps: ptr::null(),
    name: MODULE_NAME_CSTR.as_ptr().cast::<c_char>(),
    functions: EMPTY_METHODS.as_ptr(),
    module_startup_func: Some(zm_startup_dinkydb),
    module_shutdown_func: Some(zm_shutdown_dinkydb),
    request_startup_func: Some(zm_activate_dinkydb),
    request_shutdown_func: Some(zm_deactivate_dinkydb),
    info_func: Some(zm_info_dinkydb),
    version: _VERSION_CSTR.as_ptr().cast::<c_char>(),
    globals_size: 0,
    globals_ptr: ptr::null_mut(),
    globals_ctor: ptr::null(),
    globals_dtor: ptr::null(),
    post_deactivate_func: ptr::null(),
    module_started: 0,
    type_: 0,
    _pad2: [0; 3],
    handle: ptr::null_mut(),
    module_number: 0,
    _pad3: 0,
    build_id: ZEND_MODULE_BUILD_ID.as_ptr().cast::<c_char>(),
};

/// Entrypoint invoked by PHP's `dlopen` loader to obtain the `dinkydb` module descriptor.
///
/// # Safety
/// Called exclusively by PHP's single-threaded module loader during engine startup.
#[no_mangle]
pub unsafe extern "C" fn get_module() -> *mut zend_module_entry {
    ptr::addr_of_mut!(MODULE_ENTRY)
}
