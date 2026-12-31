//! Bit-exact PHP 8.5 NTS (`API20250925,NTS`) Zend Engine C-ABI bindings, `CustomObject<T>`,
//! `ShapeTemplate` pre-hashed `HashTable` cloner, and `zend_string` / `zval` helpers.
//!
//! Ownership: confines all `unsafe` Zend Engine FFI pointer operations behind compile-time
//! LP64 (`x86_64` & `aarch64`) `size_of` / `offset_of` layout assertions verified against
//! PHP 8.5 NTS headers (`API20250925,NTS`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::collections::HashMap;
use std::ffi::{c_char, c_int, c_uchar, c_uint, c_void};
use std::mem::{offset_of, size_of};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

// ======================================================================
// PHP 8.5 NTS (`API20250925,NTS`) Verified Constants
// ======================================================================

pub const ZEND_MODULE_API_NO: c_uint = 20250925;
pub const ZEND_MODULE_BUILD_ID: &[u8] = b"API20250925,NTS\0";

pub const SUCCESS: c_int = 0;
pub const FAILURE: c_int = -1;

pub const IS_UNDEF: u8 = 0;
pub const IS_NULL: u8 = 1;
pub const IS_FALSE: u8 = 2;
pub const IS_TRUE: u8 = 3;
pub const IS_LONG: u8 = 4;
pub const IS_DOUBLE: u8 = 5;
pub const IS_STRING: u8 = 6;
pub const IS_ARRAY: u8 = 7;
pub const IS_OBJECT: u8 = 8;
pub const IS_REFERENCE: u8 = 10;
pub const IS_CALLABLE: u8 = 12;
pub const IS_VOID: u8 = 14;
pub const IS_MIXED: u8 = 16;
pub const _IS_BOOL: u8 = 18;

pub const IS_STRING_EX: u32 = 0x0106;
pub const IS_INTERNED_STRING_EX: u32 = 0x0006;
pub const IS_ARRAY_EX: u32 = 0x0307;
pub const IS_OBJECT_EX: u32 = 0x0308;

pub const GC_STRING: u32 = 0x16;
pub const GC_ARRAY: u32 = 0x07;
pub const GC_OBJECT: u32 = 0x08;
pub const IS_STR_INTERNED: u32 = 0x40;
pub const IS_STR_PERSISTENT: u32 = 0x80;
pub const IS_STR_PERMANENT: u32 = 0x100;
pub const IS_STR_VALID_UTF8: u32 = 0x200;

pub const HASH_FLAG_PACKED: u32 = 0x04;
pub const HASH_FLAG_UNINITIALIZED: u32 = 0x08;
pub const HASH_FLAG_STATIC_KEYS: u32 = 0x10;

pub const ZEND_INTERNAL_CLASS: u8 = 1;
pub const ZEND_CALL_FRAME_SLOT: usize = 5;

pub const ZEND_ACC_PUBLIC: u32 = 1;
pub const ZEND_ACC_PROTECTED: u32 = 2;
pub const ZEND_ACC_PRIVATE: u32 = 4;
pub const ZEND_ACC_STATIC: u32 = 16;
pub const ZEND_ACC_FINAL: u32 = 32;
pub const ZEND_ACC_READONLY: u32 = 128;
pub const ZEND_ACC_READONLY_CLASS: u32 = 65536;
pub const ZEND_ACC_NOT_SERIALIZABLE: u32 = 536870912;

pub const MAY_BE_NULL: u32 = 0x0002;
pub const MAY_BE_FALSE: u32 = 0x0004;
pub const MAY_BE_TRUE: u32 = 0x0008;
pub const MAY_BE_BOOL: u32 = 0x000c;
pub const MAY_BE_LONG: u32 = 0x0010;
pub const MAY_BE_DOUBLE: u32 = 0x0020;
pub const MAY_BE_STRING: u32 = 0x0040;
pub const MAY_BE_ARRAY: u32 = 0x0080;
pub const MAY_BE_OBJECT: u32 = 0x0100;
pub const MAY_BE_ANY: u32 = 0x03fe;
pub const MAY_BE_CALLABLE: u32 = 0x1000;
pub const MAY_BE_VOID: u32 = 0x4000;

pub const PHP_JSON_OBJECT_AS_ARRAY: i64 = 1;

// ======================================================================
// Exact 64-Bit LP64 Zend Struct Layouts (`x86_64` & `aarch64`)
// ======================================================================

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zend_refcounted_h {
    pub refcount: u32,
    pub type_info: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union zend_value {
    pub lval: i64,
    pub dval: f64,
    pub str_: *mut zend_string,
    pub arr: *mut zend_array,
    pub obj: *mut zend_object,
    pub ptr: *mut c_void,
    pub ww: [u32; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zval {
    pub value: zend_value,
    pub u1: u32,
    pub u2: u32,
}

#[repr(C)]
pub struct zend_string {
    pub gc: zend_refcounted_h,
    pub h: u64,
    pub len: usize,
    pub val: [u8; 1],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bucket {
    pub val: zval,
    pub h: u64,
    pub key: *mut zend_string,
}

pub type dtor_func_t = Option<unsafe extern "C" fn(pDest: *mut zval)>;

#[repr(C)]
pub struct zend_array {
    pub gc: zend_refcounted_h,
    pub u_flags: u32,
    pub nTableMask: u32,
    pub arData: *mut Bucket,
    pub nNumUsed: u32,
    pub nNumOfElements: u32,
    pub nTableSize: u32,
    pub nInternalPointer: u32,
    pub nNextFreeElement: i64,
    pub pDestructor: dtor_func_t,
}

pub type zend_object_free_obj_t = Option<unsafe extern "C" fn(object: *mut zend_object)>;
pub type zend_object_dtor_obj_t = Option<unsafe extern "C" fn(object: *mut zend_object)>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zend_object_handlers {
    pub offset: c_int,
    pub _pad: c_int,
    pub free_obj: zend_object_free_obj_t,
    pub dtor_obj: zend_object_dtor_obj_t,
    pub clone_obj: *const c_void,
    pub _rest: [u8; 208 - 32],
}

#[repr(C)]
pub struct zend_object {
    pub gc: zend_refcounted_h,
    pub handle: u32,
    pub extra_flags: u32,
    pub ce: *mut zend_class_entry,
    pub handlers: *const zend_object_handlers,
    pub properties: *mut zend_array,
    pub properties_table: [zval; 1],
}

#[repr(C)]
pub struct zend_execute_data {
    pub opline: *const c_void,
    pub call: *mut zend_execute_data,
    pub return_value: *mut zval,
    pub func: *mut c_void,
    pub This: zval,
    pub prev_execute_data: *mut zend_execute_data,
    pub symbol_table: *mut zend_array,
    pub run_time_cache: *mut *mut c_void,
    pub extra_named_params: *mut zend_array,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zend_type {
    pub ptr: *const c_void,
    pub type_mask: u32,
    pub _pad: u32,
}

// SAFETY: `zend_type` tables are static immutable registration descriptors initialized at compile time.
unsafe impl Sync for zend_type {}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zend_internal_arg_info {
    pub name: *const c_char,
    pub type_: zend_type,
    pub default_value: *const c_char,
}

// SAFETY: `zend_internal_arg_info` tables are static immutable registration descriptors.
unsafe impl Sync for zend_internal_arg_info {}

pub type zif_handler =
    Option<unsafe extern "C" fn(execute_data: *mut zend_execute_data, return_value: *mut zval)>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zend_function_entry {
    pub fname: *const c_char,
    pub handler: zif_handler,
    pub arg_info: *const zend_internal_arg_info,
    pub num_args: u32,
    pub flags: u32,
    pub frameless_function_infos: *const c_void,
    pub doc_comment: *const c_char,
}

// SAFETY: `zend_function_entry` tables are static immutable registration descriptors.
unsafe impl Sync for zend_function_entry {}

pub type create_object_func_t =
    Option<unsafe extern "C" fn(class_type: *mut zend_class_entry) -> *mut zend_object>;

#[repr(C)]
pub struct zend_class_entry {
    pub type_: c_char,
    pub _pad0: [u8; 7],
    pub name: *mut zend_string,
    pub parent_or_name: *mut zend_class_entry,
    pub refcount: c_int,
    pub ce_flags: u32,
    pub default_properties_count: c_int,
    pub default_static_members_count: c_int,
    pub _mid_before_handlers: [u8; 360 - 40],
    pub default_object_handlers: *const zend_object_handlers,
    pub _mid_368_384: [u8; 384 - 368],
    pub create_object: create_object_func_t,
    pub get_iterator: *const c_void,
    pub _mid_400_504: [u8; 504 - 400],
    pub builtin_functions: *const zend_function_entry,
    pub module: *mut zend_module_entry,
}

#[repr(C)]
pub struct zend_fcall_info {
    pub size: usize,
    pub function_name: zval,
    pub retval: *mut zval,
    pub params: *mut zval,
    pub object: *mut zend_object,
    pub param_count: u32,
    pub _pad: u32,
    pub named_params: *mut zend_array,
}

#[repr(C)]
pub struct zend_fcall_info_cache {
    pub function_handler: *mut c_void,
    pub calling_scope: *mut zend_class_entry,
    pub called_scope: *mut zend_class_entry,
    pub object: *mut zend_object,
    pub _extra: *mut c_void,
}

pub type startup_func_t = Option<unsafe extern "C" fn(type_: c_int, module_number: c_int) -> c_int>;
pub type shutdown_func_t =
    Option<unsafe extern "C" fn(type_: c_int, module_number: c_int) -> c_int>;
pub type info_func_t = Option<unsafe extern "C" fn(zend_module: *mut zend_module_entry)>;

#[repr(C)]
pub struct zend_module_entry {
    pub size: u16,
    pub _pad0: u16,
    pub zend_api: c_uint,
    pub zend_debug: c_uchar,
    pub zts: c_uchar,
    pub _pad1: [u8; 6],
    pub ini_entry: *const c_void,
    pub deps: *const c_void,
    pub name: *const c_char,
    pub functions: *const zend_function_entry,
    pub module_startup_func: startup_func_t,
    pub module_shutdown_func: shutdown_func_t,
    pub request_startup_func: startup_func_t,
    pub request_shutdown_func: shutdown_func_t,
    pub info_func: info_func_t,
    pub version: *const c_char,
    pub globals_size: usize,
    pub globals_ptr: *mut c_void,
    pub globals_ctor: *const c_void,
    pub globals_dtor: *const c_void,
    pub post_deactivate_func: *const c_void,
    pub module_started: c_int,
    pub type_: c_uchar,
    pub _pad2: [u8; 3],
    pub handle: *mut c_void,
    pub module_number: c_int,
    pub _pad3: u32,
    pub build_id: *const c_char,
}

// SAFETY: `zend_module_entry` is owned by the single-threaded NTS Zend Engine during module lifecycle.
unsafe impl Sync for zend_module_entry {}

// Compile-time layout assertions proving bit-exact LP64 match with PHP 8.5 (`API20250925,NTS`) C headers.
const _: () = {
    assert!(size_of::<zval>() == 16);
    assert!(offset_of!(zval, value) == 0);
    assert!(offset_of!(zval, u1) == 8);
    assert!(offset_of!(zval, u2) == 12);

    assert!(size_of::<zend_refcounted_h>() == 8);
    assert!(size_of::<zend_string>() == 32);
    assert!(offset_of!(zend_string, gc) == 0);
    assert!(offset_of!(zend_string, h) == 8);
    assert!(offset_of!(zend_string, len) == 16);
    assert!(offset_of!(zend_string, val) == 24);

    assert!(size_of::<Bucket>() == 32);
    assert!(offset_of!(Bucket, val) == 0);
    assert!(offset_of!(Bucket, h) == 16);
    assert!(offset_of!(Bucket, key) == 24);

    assert!(size_of::<zend_array>() == 56);
    assert!(offset_of!(zend_array, nTableMask) == 12);
    assert!(offset_of!(zend_array, arData) == 16);
    assert!(offset_of!(zend_array, nNumUsed) == 24);
    assert!(offset_of!(zend_array, nNumOfElements) == 28);
    assert!(offset_of!(zend_array, nTableSize) == 32);
    assert!(offset_of!(zend_array, pDestructor) == 48);

    assert!(size_of::<zend_object>() == 56);
    assert!(offset_of!(zend_object, ce) == 16);
    assert!(offset_of!(zend_object, handlers) == 24);
    assert!(offset_of!(zend_object, properties) == 32);
    assert!(offset_of!(zend_object, properties_table) == 40);

    assert!(size_of::<zend_object_handlers>() == 208);
    assert!(offset_of!(zend_object_handlers, free_obj) == 8);
    assert!(offset_of!(zend_object_handlers, dtor_obj) == 16);

    assert!(size_of::<zend_function_entry>() == 48);
    assert!(size_of::<zend_internal_arg_info>() == 32);
    assert!(size_of::<zend_type>() == 16);

    assert!(size_of::<zend_class_entry>() == 520);
    assert!(offset_of!(zend_class_entry, ce_flags) == 28);
    assert!(offset_of!(zend_class_entry, default_properties_count) == 32);
    assert!(offset_of!(zend_class_entry, default_object_handlers) == 360);
    assert!(offset_of!(zend_class_entry, create_object) == 384);
    assert!(offset_of!(zend_class_entry, builtin_functions) == 504);
    assert!(offset_of!(zend_class_entry, module) == 512);

    assert!(size_of::<zend_execute_data>() == 80);
    assert!(offset_of!(zend_execute_data, This) == 32);

    assert!(size_of::<zend_fcall_info>() == 64);
    assert!(size_of::<zend_module_entry>() == 168);
    assert!(offset_of!(zend_module_entry, zend_api) == 4);
    assert!(offset_of!(zend_module_entry, name) == 32);
    assert!(offset_of!(zend_module_entry, module_startup_func) == 48);
    assert!(offset_of!(zend_module_entry, request_shutdown_func) == 72);
    assert!(offset_of!(zend_module_entry, build_id) == 160);
};

// ======================================================================
// Exported Symbols Resolved Dynamically From Host `php` / `php-fpm`
// ======================================================================

pub type zend_string_init_interned_func_t =
    unsafe extern "C" fn(str_: *const c_char, size: usize, permanent: bool) -> *mut zend_string;

extern "C" {
    pub fn _emalloc(size: usize) -> *mut c_void;
    pub fn _efree(ptr: *mut c_void);

    pub static mut zend_string_init_interned: zend_string_init_interned_func_t;
    pub static std_object_handlers: zend_object_handlers;

    pub static mut spl_ce_RuntimeException: *mut zend_class_entry;
    pub static mut zend_ce_exception: *mut zend_class_entry;
    pub static mut zend_ce_countable: *mut zend_class_entry;
    pub static mut zend_ce_iterator: *mut zend_class_entry;
    pub static mut zend_ce_traversable: *mut zend_class_entry;
    pub static mut zend_ce_stringable: *mut zend_class_entry;

    pub fn _zend_new_array_0() -> *mut zend_array;
    pub fn _zend_new_array(size: u32) -> *mut zend_array;
    pub fn zend_hash_real_init_mixed(ht: *mut zend_array);
    pub fn zend_hash_real_init_packed(ht: *mut zend_array);
    pub fn zend_hash_add_new(
        ht: *mut zend_array,
        key: *mut zend_string,
        pData: *mut zval,
    ) -> *mut zval;
    pub fn zend_hash_str_update(
        ht: *mut zend_array,
        str_: *const c_char,
        len: usize,
        pData: *mut zval,
    ) -> *mut zval;
    pub fn zend_hash_index_add_new(ht: *mut zend_array, h: u64, pData: *mut zval) -> *mut zval;
    pub fn zend_hash_next_index_insert(ht: *mut zend_array, pData: *mut zval) -> *mut zval;
    pub fn zend_array_destroy(ht: *mut zend_array);
    pub fn zval_ptr_dtor(zval_ptr: *mut zval);

    pub fn zend_register_internal_class_ex(
        class_entry: *mut zend_class_entry,
        parent_ce: *mut zend_class_entry,
    ) -> *mut zend_class_entry;
    pub fn zend_register_internal_enum(
        name: *const c_char,
        type_: u8,
        functions: *const zend_function_entry,
    ) -> *mut zend_class_entry;
    pub fn zend_enum_add_case(
        ce: *mut zend_class_entry,
        case_name: *mut zend_string,
        value: *mut zval,
    );
    pub fn zend_class_implements(class_entry: *mut zend_class_entry, num_interfaces: c_int, ...);

    pub fn zend_declare_property_null(
        ce: *mut zend_class_entry,
        name: *const c_char,
        name_length: usize,
        access_type: c_int,
    ) -> c_int;
    pub fn zend_declare_property_long(
        ce: *mut zend_class_entry,
        name: *const c_char,
        name_length: usize,
        value: i64,
        access_type: c_int,
    ) -> c_int;
    pub fn zend_declare_property_double(
        ce: *mut zend_class_entry,
        name: *const c_char,
        name_length: usize,
        value: f64,
        access_type: c_int,
    ) -> c_int;
    pub fn zend_declare_property_string(
        ce: *mut zend_class_entry,
        name: *const c_char,
        name_length: usize,
        value: *const c_char,
        access_type: c_int,
    ) -> c_int;
    pub fn zend_update_property_long(
        scope: *mut zend_class_entry,
        object: *mut zend_object,
        name: *const c_char,
        name_length: usize,
        value: i64,
    );
    pub fn zend_update_property_double(
        scope: *mut zend_class_entry,
        object: *mut zend_object,
        name: *const c_char,
        name_length: usize,
        value: f64,
    );
    pub fn zend_update_property_str(
        scope: *mut zend_class_entry,
        object: *mut zend_object,
        name: *const c_char,
        name_length: usize,
        value: *mut zend_string,
    );
    pub fn zend_read_property(
        scope: *mut zend_class_entry,
        object: *mut zend_object,
        name: *const c_char,
        name_length: usize,
        silent: bool,
        rv: *mut zval,
    ) -> *mut zval;

    pub fn zend_object_std_init(object: *mut zend_object, ce: *mut zend_class_entry);
    pub fn zend_object_std_dtor(object: *mut zend_object);
    pub fn object_properties_init(object: *mut zend_object, class_type: *mut zend_class_entry);

    pub fn zend_throw_exception(
        exception_ce: *mut zend_class_entry,
        message: *const c_char,
        code: i64,
    ) -> *mut zend_object;

    pub fn zend_is_callable(
        callable: *mut zval,
        check_flags: u32,
        callable_name: *mut *mut zend_string,
    ) -> bool;
    pub fn zend_fcall_info_call(
        fci: *mut zend_fcall_info,
        fcc: *mut zend_fcall_info_cache,
        retval: *mut zval,
        args: *mut zval,
    ) -> c_int;
    pub fn zend_call_function(
        fci: *mut zend_fcall_info,
        fci_cache: *mut zend_fcall_info_cache,
    ) -> c_int;

    pub fn php_info_print_table_start();
    pub fn php_info_print_table_header(num_cols: c_int, ...);
    pub fn php_info_print_table_row(num_cols: c_int, ...);
    pub fn php_info_print_table_end();

    pub fn zend_ini_str(name: *const c_char, name_len: usize, orig: bool) -> *mut c_char;
    pub fn zend_ini_long(name: *const c_char, name_len: usize, orig: bool) -> i64;

    pub fn php_json_decode_ex(
        return_value: *mut zval,
        str_: *const c_char,
        str_len: usize,
        options: i64,
        depth: i64,
    ) -> c_int;
}

// ======================================================================
// Inline Zend Memory, `zval`, String, Panic-Guard, & Object Helpers
// ======================================================================

/// Computes Zend's exact 64-bit DJBX33A hash (`zend_inline_hash_func`).
#[inline]
pub fn zend_djbx33a_hash(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 5381;
    for &b in bytes {
        hash = (hash << 5).wrapping_add(hash).wrapping_add(u64::from(b));
    }
    hash | 0x8000_0000_0000_0000
}

/// Runs a `zif_handler` body inside `catch_unwind`, throwing a PHP `RuntimeException`
/// instead of unwinding across the C ABI boundary if Rust panics.
///
/// # Safety
/// Must be called on a live PHP thread with `exception_ce` pointing to a registered
/// `Throwable`/`Exception` class (or null to fall back to `spl_ce_RuntimeException`).
pub unsafe fn catch_zend_panic<F: FnOnce()>(exception_ce: *mut zend_class_entry, f: F) {
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        // SAFETY: Throwing into Zend Engine on an active PHP thread; message is static NUL-terminated.
        unsafe {
            let ce = if exception_ce.is_null() {
                spl_ce_RuntimeException
            } else {
                exception_ce
            };
            zend_throw_exception(ce, c"internal Rust extension panic".as_ptr(), 0);
        }
    }
}

/// Allocates one per-request `zend_string` on `zend_mm_heap` in a single `_emalloc`.
///
/// # Safety
/// Must be called on a live PHP thread inside a request (`RINIT`..`RSHUTDOWN`).
#[inline]
pub unsafe fn zstr_alloc_emalloc(bytes: &[u8]) -> *mut zend_string {
    let len = bytes.len();
    let aligned_bytes = (24 + len + 1 + 7) & !7;
    // SAFETY: `_emalloc` returns an 8-byte aligned slice from Zend's per-request arena.
    let raw = unsafe { _emalloc(aligned_bytes).cast::<zend_string>() };
    // SAFETY: Initializing header + payload + trailing NUL within `aligned_bytes`.
    unsafe {
        (*raw).gc.refcount = 1;
        (*raw).gc.type_info = GC_STRING;
        (*raw).h = 0;
        (*raw).len = len;
        let dst = ptr::addr_of_mut!((*raw).val).cast::<u8>();
        if len > 0 {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len);
        }
        *dst.add(len) = 0;
    }
    raw
}

/// Allocates a permanent interned `zend_string` (`ZSTR_IS_INTERNED`) on the C heap (`libc::malloc`)
/// with pre-computed DJBX33A hash so Zend never refcounts or frees it across HTTP requests.
///
/// # Safety
/// Intended for bounded worker/module-lifetime column names and class registrations.
pub unsafe fn zstr_alloc_permanent_interned(bytes: &[u8]) -> *mut zend_string {
    let len = bytes.len();
    let aligned_bytes = (24 + len + 1 + 7) & !7;
    // SAFETY: System `malloc` survives Zend per-request `zend_mm_heap` resets.
    let raw = unsafe { libc::malloc(aligned_bytes).cast::<zend_string>() };
    assert!(
        !raw.is_null(),
        "OOM allocating permanent interned zend_string"
    );
    // SAFETY: Initializing full `zend_string` struct with `IS_STR_INTERNED | IS_STR_PERSISTENT | IS_STR_PERMANENT`.
    unsafe {
        (*raw).gc.refcount = 2;
        (*raw).gc.type_info = GC_STRING | IS_STR_INTERNED | IS_STR_PERSISTENT | IS_STR_PERMANENT;
        (*raw).h = zend_djbx33a_hash(bytes);
        (*raw).len = len;
        let dst = ptr::addr_of_mut!((*raw).val).cast::<u8>();
        if len > 0 {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, len);
        }
        *dst.add(len) = 0;
    }
    raw
}

/// Reads a `zend_string` as a byte slice.
///
/// # Safety
/// `s` must be a valid non-null `*const zend_string`.
#[inline]
pub unsafe fn zstr_as_bytes<'a>(s: *const zend_string) -> &'a [u8] {
    // SAFETY: `s` is valid and `val` has `(*s).len` contiguous initialized bytes.
    unsafe {
        let len = (*s).len;
        let data = ptr::addr_of!((*s).val).cast::<u8>();
        slice::from_raw_parts(data, len)
    }
}

/// Writes `IS_NULL` into `zv` without touching `u2` (safe for `ShapeTemplate` buckets).
///
/// # Safety
/// `zv` must point to writable `zval` storage.
#[inline]
pub unsafe fn zval_set_null(zv: *mut zval) {
    // SAFETY: Writing 16-byte `zval` tag to valid pointer.
    unsafe {
        (*zv).value.lval = 0;
        (*zv).u1 = u32::from(IS_NULL);
    }
}

/// Writes `IS_TRUE` / `IS_FALSE` into `zv` without touching `u2`.
///
/// # Safety
/// `zv` must point to writable `zval` storage.
#[inline]
pub unsafe fn zval_set_bool(zv: *mut zval, b: bool) {
    // SAFETY: Writing 16-byte `zval` tag to valid pointer.
    unsafe {
        (*zv).value.lval = 0;
        (*zv).u1 = u32::from(if b { IS_TRUE } else { IS_FALSE });
    }
}

/// Writes inline `IS_LONG` into `zv` with zero heap allocation and without touching `u2`.
///
/// # Safety
/// `zv` must point to writable `zval` storage.
#[inline]
pub unsafe fn zval_set_long(zv: *mut zval, v: i64) {
    // SAFETY: Writing inline `IS_LONG` without heap allocation.
    unsafe {
        (*zv).value.lval = v;
        (*zv).u1 = u32::from(IS_LONG);
    }
}

/// Writes inline `IS_DOUBLE` into `zv` with zero heap allocation and without touching `u2`.
///
/// # Safety
/// `zv` must point to writable `zval` storage.
#[inline]
pub unsafe fn zval_set_double(zv: *mut zval, v: f64) {
    // SAFETY: Writing inline `IS_DOUBLE` without heap allocation.
    unsafe {
        (*zv).value.dval = v;
        (*zv).u1 = u32::from(IS_DOUBLE);
    }
}

/// Assigns `s` into `zv`, transferring refcount ownership without touching `u2`.
///
/// # Safety
/// `zv` and `s` must be valid and caller transfers one refcount of `s` to `zv`.
#[inline]
pub unsafe fn zval_set_zstr(zv: *mut zval, s: *mut zend_string) {
    // SAFETY: `s` is a valid non-null `zend_string*` whose refcount belongs to `zv`.
    unsafe {
        (*zv).value.str_ = s;
        (*zv).u1 = if ((*s).gc.type_info & IS_STR_INTERNED) != 0 {
            IS_INTERNED_STRING_EX
        } else {
            IS_STRING_EX
        };
    }
}

/// Allocates a request-scoped `zend_string` from `bytes` and stores it in `zv`.
///
/// # Safety
/// Must be called inside an active PHP request with writable `zv`.
#[inline]
pub unsafe fn zval_set_bytes(zv: *mut zval, bytes: &[u8]) {
    // SAFETY: Allocates request-scoped `zend_string` and transfers ownership to `zv`.
    unsafe {
        let s = zstr_alloc_emalloc(bytes);
        zval_set_zstr(zv, s);
    }
}

/// Assigns `arr` into `zv`, transferring ownership without touching `u2`.
///
/// # Safety
/// `zv` and `arr` must be valid and caller transfers ownership of `arr` to `zv`.
#[inline]
pub unsafe fn zval_set_array(zv: *mut zval, arr: *mut zend_array) {
    // SAFETY: `arr` is a valid `zend_array*` transferring refcount ownership to `zv`.
    unsafe {
        (*zv).value.arr = arr;
        (*zv).u1 = IS_ARRAY_EX;
    }
}

/// Assigns `obj` into `zv`, transferring ownership without touching `u2`.
///
/// # Safety
/// `zv` and `obj` must be valid and caller transfers ownership of `obj` to `zv`.
#[inline]
pub unsafe fn zval_set_object(zv: *mut zval, obj: *mut zend_object) {
    // SAFETY: `obj` is a valid `zend_object*` transferring refcount ownership to `zv`.
    unsafe {
        (*zv).value.obj = obj;
        (*zv).u1 = IS_OBJECT_EX;
    }
}

/// Call-frame helper: number of arguments passed to `execute_data`.
///
/// # Safety
/// `ex` must be a valid Zend call-frame `execute_data` pointer.
#[inline]
pub unsafe fn call_num_args(ex: *mut zend_execute_data) -> usize {
    // SAFETY: `ex->This.u2` holds `num_args` in Zend Engine 8.5 call frames.
    unsafe { (*ex).This.u2 as usize }
}

/// Call-frame helper: pointer to 1-indexed argument (`idx_1 >= 1`).
///
/// # Safety
/// `ex` must be valid and `1 <= idx_1 <= call_num_args(ex)`.
#[inline]
pub unsafe fn call_arg(ex: *mut zend_execute_data, idx_1: usize) -> *mut zval {
    // SAFETY: Arguments live immediately after the 5-zval (80B) `zend_execute_data` header.
    unsafe { ex.cast::<zval>().add(ZEND_CALL_FRAME_SLOT + idx_1 - 1) }
}

/// Dereferences `IS_REFERENCE` `zval`s transparently.
///
/// # Safety
/// `zv` must be a valid non-null `zval` pointer.
#[inline]
pub unsafe fn zval_deref(mut zv: *mut zval) -> *mut zval {
    // SAFETY: If `u1 & 0xff == IS_REFERENCE`, `value.ptr` points to `zend_reference { gc (8B), sources (8B), val (zval) }`.
    unsafe {
        if ((*zv).u1 & 0xff) == u32::from(IS_REFERENCE) {
            zv = (*zv).value.ptr.cast::<u8>().add(16).cast::<zval>();
        }
        zv
    }
}

/// Extracts the Zend type tag (`IS_*`) from `zv`.
///
/// # Safety
/// `zv` must be a valid non-null `zval` pointer.
#[inline]
pub unsafe fn zval_type(zv: *const zval) -> u8 {
    // SAFETY: Low byte of `u1` is the Zend type tag.
    unsafe { ((*zv).u1 & 0xff) as u8 }
}

/// Matches Zend's `_zend_handle_numeric_str_ex` rule: canonical base-10 integer strings
/// (`"0"`, `"42"`, `"-7"`) without leading zeros become integer keys in PHP arrays.
pub fn is_php_numeric_array_key(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    if bytes == b"0" {
        return true;
    }
    let digits = if bytes[0] == b'-' { &bytes[1..] } else { bytes };
    if digits.is_empty() || digits[0] < b'1' || digits[0] > b'9' {
        return false;
    }
    digits.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| s.parse::<i64>().ok())
            .is_some()
}

/// Inserts `val` under `key`, honoring PHP's numeric string-key coercion rule (`"1"` -> integer `1`).
///
/// # Safety
/// `ht` and `val` must be valid initialized Zend pointers inside an active request.
#[inline]
pub unsafe fn update_assoc_or_numeric_str_key(ht: *mut zend_array, key: &str, val: *mut zval) {
    // SAFETY: Matches PHP's array key rule (`"1"` -> integer index `1`).
    unsafe {
        if is_php_numeric_array_key(key.as_bytes()) {
            if let Ok(idx) = key.parse::<i64>() {
                zend_hash_index_add_new(ht, idx as u64, val);
                return;
            }
        }
        zend_hash_str_update(ht, key.as_ptr().cast::<c_char>(), key.len(), val);
    }
}

// ======================================================================
// Custom Rust-Backed Zend Object Wrapper (`CustomObject<T>`)
// ======================================================================

/// Generic wrapper embedding a Rust `T` immediately before `zend_object` (whose trailing
/// `properties_table[1]` flexible array must always sit at the tail of the allocation).
#[repr(C)]
pub struct CustomObject<T> {
    pub inner: Option<T>,
    pub std: zend_object,
}

impl<T> CustomObject<T> {
    #[inline]
    pub const fn std_offset() -> usize {
        offset_of!(Self, std)
    }

    /// Allocates a `CustomObject<T>` on Zend's per-request heap and initializes `std`.
    ///
    /// # Safety
    /// `ce` must be a registered `zend_class_entry*` whose `handlers` has `offset == Self::std_offset()`.
    pub unsafe fn alloc(
        ce: *mut zend_class_entry,
        handlers: *const zend_object_handlers,
        payload: T,
    ) -> *mut zend_object {
        // SAFETY: Compute extra inline property slots beyond `properties_table[1]`.
        unsafe {
            let prop_cnt = (*ce).default_properties_count.max(1) as usize;
            let extra_bytes = (prop_cnt - 1) * size_of::<zval>();
            let total_bytes = size_of::<Self>() + extra_bytes;
            let raw = _emalloc(total_bytes).cast::<u8>();
            ptr::write_bytes(raw, 0, total_bytes);
            let wrapper = raw.cast::<Self>();
            ptr::write(ptr::addr_of_mut!((*wrapper).inner), Some(payload));
            let obj_ptr = ptr::addr_of_mut!((*wrapper).std);
            zend_object_std_init(obj_ptr, ce);
            object_properties_init(obj_ptr, ce);
            (*obj_ptr).handlers = handlers;
            obj_ptr
        }
    }

    /// Recovers `&mut CustomObject<T>` from a `*mut zend_object`.
    ///
    /// # Safety
    /// `obj` must be an instance allocated by `CustomObject::<T>::alloc`.
    #[inline]
    pub unsafe fn from_zend_obj<'a>(obj: *mut zend_object) -> &'a mut Self {
        // SAFETY: Subtract fixed `offset_of!(Self, std)` to reach enclosing `CustomObject<T>`.
        unsafe { &mut *obj.cast::<u8>().sub(Self::std_offset()).cast::<Self>() }
    }

    /// Standard `free_obj` handler dropping `T` and running `zend_object_std_dtor`.
    /// Note: Zend Engine itself calls `efree((char*)obj - handlers->offset)` after `free_obj` returns.
    ///
    /// # Safety
    /// Invoked by Zend's object store destructor when `obj` refcount reaches zero.
    pub unsafe extern "C" fn free_obj_cb(obj: *mut zend_object) {
        // SAFETY: `obj` was created by `CustomObject::<T>::alloc`.
        unsafe {
            let wrapper = Self::from_zend_obj(obj);
            let _ = wrapper.inner.take();
            zend_object_std_dtor(obj);
        }
    }
}

// ======================================================================
// Pre-Hashed Shape-Cloned Zend `HashTable` (`ShapeTemplate`)
// ======================================================================

/// Cached prototype `HashTable` shape for a distinct ordered set of unique associative keys.
/// Eliminates `O(Rows * Cols)` column-name hashing and `zend_hash_*` insertion loops.
pub struct ShapeTemplate {
    pub col_count: usize,
    pub u_flags: u32,
    pub table_mask: u32,
    pub table_size: u32,
    pub next_free_element: i64,
    pub hash_bytes: usize,
    pub used_slab_bytes: usize,
    /// Snapshot of `[arHash (-hash_bytes .. 0) | Bucket[0 .. col_count]]` built by Zend itself.
    pub raw_slab: Vec<u8>,
}

impl ShapeTemplate {
    /// Builds a reusable `ShapeTemplate` from `columns`, or returns `None` when `columns` is empty,
    /// exceeds 512 keys, has duplicate keys, or contains PHP numeric string keys (`"0"`, `"42"`).
    ///
    /// # Safety
    /// Must be called inside an initialized PHP runtime.
    pub unsafe fn try_build(
        columns: &[String],
        intern_cache: &mut HashMap<String, usize>,
    ) -> Option<Self> {
        let k = columns.len();
        if k == 0 || k > 512 {
            return None;
        }
        for i in 0..k {
            for j in (i + 1)..k {
                if columns[i] == columns[j] {
                    return None;
                }
            }
        }

        // SAFETY: Build 1 prototype Zend array using permanent interned keys so `ZSTR_IS_INTERNED`
        // holds and `HASH_FLAG_STATIC_KEYS` is valid without per-row key refcounting.
        unsafe {
            let proto = _zend_new_array(k as u32);
            zend_hash_real_init_mixed(proto);

            let mut dummy_null = zval {
                value: zend_value { lval: 0 },
                u1: u32::from(IS_NULL),
                u2: 0,
            };

            // Hard cap on permanent `libc::malloc` interned column strings so dynamic/aliased SQL
            // queries never leak worker memory monotonically across requests.
            const MAX_INTERNED_COLS: usize = 8192;
            for col in columns {
                let zkey = if let Some(&ptr_usize) = intern_cache.get(col) {
                    ptr_usize as *mut zend_string
                } else {
                    if intern_cache.len() >= MAX_INTERNED_COLS {
                        zend_array_destroy(proto);
                        return None;
                    }
                    let s = zstr_alloc_permanent_interned(col.as_bytes());
                    intern_cache.insert(col.clone(), s as usize);
                    s
                };
                if is_php_numeric_array_key(col.as_bytes()) {
                    zend_array_destroy(proto);
                    return None;
                }
                let added = zend_hash_add_new(proto, zkey, &mut dummy_null);
                if added.is_null() {
                    zend_array_destroy(proto);
                    return None;
                }
            }

            if (*proto).nNumUsed as usize != k || ((*proto).u_flags & HASH_FLAG_PACKED) != 0 {
                zend_array_destroy(proto);
                return None;
            }

            let table_mask = (*proto).nTableMask;
            let hash_slots = (-(table_mask as i32)) as usize;
            let hash_bytes = hash_slots * size_of::<u32>();
            let used_slab_bytes = hash_bytes + k * size_of::<Bucket>();
            let data_start = (*proto).arData.cast::<u8>().sub(hash_bytes);
            let raw_slab = slice::from_raw_parts(data_start, used_slab_bytes).to_vec();

            let tpl = Self {
                col_count: k,
                u_flags: (*proto).u_flags,
                table_mask,
                table_size: (*proto).nTableSize,
                next_free_element: (*proto).nNextFreeElement,
                hash_bytes,
                used_slab_bytes,
                raw_slab,
            };
            zend_array_destroy(proto);
            Some(tpl)
        }
    }

    /// Clones an empty pre-hashed row `zend_array` whose `Bucket[0..col_count]` slots are ready
    /// to be stamped in-place via `((*ht).arData.add(ci)).val` (preserving `u2`!).
    ///
    /// # Safety
    /// Must be called inside an active PHP request.
    #[inline]
    pub unsafe fn instantiate_row(&self) -> *mut zend_array {
        // SAFETY: `_zend_new_array` + `zend_hash_real_init_mixed` allocates the exact Zend slab size,
        // and `raw_slab` copies the verified `arHash` + `Bucket` skeleton in one `memcpy`.
        unsafe {
            let ht = _zend_new_array(self.col_count as u32);
            zend_hash_real_init_mixed(ht);
            debug_assert_eq!((*ht).nTableMask, self.table_mask);
            debug_assert_eq!((*ht).nTableSize, self.table_size);

            let dst = (*ht).arData.cast::<u8>().sub(self.hash_bytes);
            ptr::copy_nonoverlapping(self.raw_slab.as_ptr(), dst, self.used_slab_bytes);
            (*ht).u_flags = self.u_flags;
            (*ht).nNumUsed = self.col_count as u32;
            (*ht).nNumOfElements = self.col_count as u32;
            (*ht).nInternalPointer = 0;
            (*ht).nNextFreeElement = self.next_free_element;
            ht
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn djbx33a_sets_high_bit_and_is_deterministic() {
        let h_empty = zend_djbx33a_hash(b"");
        assert_eq!(h_empty, 5381 | 0x8000_0000_0000_0000);
        let h_id = zend_djbx33a_hash(b"id");
        assert_ne!(h_id, zend_djbx33a_hash(b"ID"));
        assert_ne!(h_id & 0x8000_0000_0000_0000, 0);
    }

    #[test]
    fn numeric_array_key_matches_php_rules() {
        assert!(is_php_numeric_array_key(b"0"));
        assert!(is_php_numeric_array_key(b"42"));
        assert!(is_php_numeric_array_key(b"-7"));
        assert!(!is_php_numeric_array_key(b""));
        assert!(!is_php_numeric_array_key(b"01"));
        assert!(!is_php_numeric_array_key(b"-0"));
        assert!(!is_php_numeric_array_key(b"+1"));
        assert!(!is_php_numeric_array_key(b"99999999999999999999999999"));
        assert!(!is_php_numeric_array_key(b"user_id"));
    }

    #[test]
    fn custom_object_offset_is_aligned() {
        assert!(CustomObject::<u64>::std_offset() >= size_of::<Option<u64>>());
        assert_eq!(CustomObject::<u64>::std_offset() % 8, 0);
    }
}
