//! `dinkydb`-specific Zend `Value` / `ColumnarMorsel` materialization built on standalone `gtfo-php`.
//!
//! All generic PHP 8.5 NTS (`API20250925,NTS`) ABI structs, layout assertions, `CustomObject<T>`,
//! `ShapeTemplate`, and `zval`/`zend_string` helpers are re-exported from [`dinkydb_php_abi::zend`].

#![allow(non_camel_case_types, non_snake_case, dead_code)]
#![deny(unsafe_op_in_unsafe_fn)]

use std::ffi::c_void;
use std::ptr;

use dinkydb::{format_decimal, format_unix_utc, Value};
use dinkydb_server::{ColumnarMorsel, MorselColumn};

pub use dinkydb_php_abi::zend::*;

/// Converts a `dinkydb::Value` directly into a Zend `zval` with zero intermediate string parsing.
///
/// # Safety
/// `zv` must be a valid pointer to an uninitialized (or `u2`-preserved) `zval` inside an active request.
#[inline]
pub unsafe fn value_into_zval(zv: *mut zval, val: &Value) {
    // SAFETY: Every branch populates `(*zv).value` and `(*zv).u1` without touching `(*zv).u2`
    // (preserving `Bucket.val.u2` collision-chain `next` links in Shape-Cloned `HashTable`s!).
    unsafe {
        match val {
            Value::Null => zval_set_null(zv),
            Value::Bool(b) => zval_set_bool(zv, *b),
            Value::Int(i) => zval_set_long(zv, *i),
            Value::Float(f) => zval_set_double(zv, *f),
            Value::Text(s) => zval_set_bytes(zv, s.as_bytes()),
            Value::Blob(b) => zval_set_bytes(zv, b),
            Value::Decimal(m, s) => {
                let formatted = format_decimal(*m, *s);
                zval_set_bytes(zv, formatted.as_bytes());
            }
            Value::Timestamp(ts) => {
                let formatted = format_unix_utc(*ts, true);
                zval_set_bytes(zv, formatted.as_bytes());
            }
            Value::Uuid(u) => {
                let formatted = format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                );
                zval_set_bytes(zv, formatted.as_bytes());
            }
            Value::Ip(ip) => {
                let formatted = ip.to_string();
                zval_set_bytes(zv, formatted.as_bytes());
            }
        }
    }
}

/// Row shape mode matching `DinkyDb\RowShape` (`0 = Map`, `1 = Tuple`, `2 = KeyPair`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhpRowShape {
    Map = 0,
    Tuple = 1,
    KeyPair = 2,
    Both = 3,
}

impl PhpRowShape {
    pub fn from_i64(v: i64) -> Self {
        match v {
            1 => Self::Tuple,
            2 => Self::KeyPair,
            3 => Self::Both,
            _ => Self::Map,
        }
    }
}

/// Materializes an entire [`ColumnarMorsel`] directly into a packed Zend `HashTable` of rows,
/// using **`ShapeTemplate` cloning** + **refcounted dictionary `zend_string` deduplication**!
///
/// # Safety
/// Must be called inside an active PHP request.
pub unsafe fn materialize_morsel_all(
    morsel: &ColumnarMorsel,
    shape: PhpRowShape,
    intern_cache: &mut std::collections::HashMap<String, usize>,
) -> *mut zend_array {
    let n = morsel.row_count as usize;
    let c = morsel.columns.len();
    if n == 0 {
        // SAFETY: Empty Zend array.
        return unsafe { _zend_new_array_0() };
    }

    if shape == PhpRowShape::Map {
        // SAFETY: Active PHP request.
        if let Some(tpl) = unsafe { ShapeTemplate::try_build(&morsel.columns, intern_cache) } {
            // SAFETY: `tpl` was built directly from `morsel.columns` (`tpl.col_count == c`).
            return unsafe { materialize_morsel_shaped(morsel, &tpl) };
        }
    }

    if shape == PhpRowShape::Tuple && c > 0 {
        // SAFETY: Active PHP request with `c > 0` tuple columns.
        return unsafe { materialize_morsel_tuples(morsel) };
    }

    let rows = morsel.to_rows().unwrap_or_default();
    // SAFETY: Active PHP request.
    unsafe { materialize_fallback_rows(&morsel.columns, &rows, shape) }
}

/// Ultra-fast columnar decoder: instantiates `N` shape-cloned row `HashTable`s, then walks each
/// column lane contiguously — allocating **1 shared `zend_string` per unique dictionary entry**!
///
/// # Safety
/// `tpl.col_count == morsel.columns.len()` inside an active PHP request.
unsafe fn materialize_morsel_shaped(
    morsel: &ColumnarMorsel,
    tpl: &ShapeTemplate,
) -> *mut zend_array {
    let n = morsel.row_count as usize;
    // SAFETY: `_zend_new_array` + `zend_hash_real_init_packed` creates a contiguous `zval[nTableSize]` list.
    unsafe {
        let outer = _zend_new_array(n as u32);
        zend_hash_real_init_packed(outer);
        let outer_zvals = (*outer).arData.cast::<zval>();

        let mut row_hts: Vec<*mut zend_array> = Vec::with_capacity(n);
        for ri in 0..n {
            let rht = tpl.instantiate_row();
            row_hts.push(rht);
            let slot = outer_zvals.add(ri);
            zval_set_array(slot, rht);
            (*slot).u2 = 0;
        }
        (*outer).nNumUsed = n as u32;
        (*outer).nNumOfElements = n as u32;
        (*outer).nInternalPointer = 0;
        (*outer).nNextFreeElement = n as i64;

        for (ci, lane) in morsel.lanes.iter().enumerate() {
            stamp_lane_into_buckets(&row_hts, ci, lane, true);
        }

        outer
    }
}

/// Fast-path packed tuple (`RowShape::Tuple`) columnar decoder (`0` string keys!).
///
/// # Safety
/// `morsel.columns.len() > 0` inside an active PHP request.
unsafe fn materialize_morsel_tuples(morsel: &ColumnarMorsel) -> *mut zend_array {
    let n = morsel.row_count as usize;
    let c = morsel.columns.len();
    // SAFETY: Packed outer list + packed inner tuple arrays.
    unsafe {
        let outer = _zend_new_array(n as u32);
        zend_hash_real_init_packed(outer);
        let outer_zvals = (*outer).arData.cast::<zval>();

        let mut row_hts: Vec<*mut zend_array> = Vec::with_capacity(n);
        for ri in 0..n {
            let rht = _zend_new_array(c as u32);
            zend_hash_real_init_packed(rht);
            (*rht).nNumUsed = c as u32;
            (*rht).nNumOfElements = c as u32;
            (*rht).nInternalPointer = 0;
            (*rht).nNextFreeElement = c as i64;
            let tuple_zvals = (*rht).arData.cast::<zval>();
            for ci in 0..c {
                let zv = tuple_zvals.add(ci);
                zval_set_null(zv);
                (*zv).u2 = 0;
            }
            row_hts.push(rht);
            let slot = outer_zvals.add(ri);
            zval_set_array(slot, rht);
            (*slot).u2 = 0;
        }
        (*outer).nNumUsed = n as u32;
        (*outer).nNumOfElements = n as u32;
        (*outer).nInternalPointer = 0;
        (*outer).nNextFreeElement = n as i64;

        for (ci, lane) in morsel.lanes.iter().enumerate() {
            stamp_lane_into_buckets(&row_hts, ci, lane, false);
        }

        outer
    }
}

/// Stamps one [`MorselColumn`] across `row_hts[0..n]` at column `ci`.
///
/// # Safety
/// Every `row_hts[ri]` must have at least `ci + 1` initialized slots.
unsafe fn stamp_lane_into_buckets(
    row_hts: &[*mut zend_array],
    ci: usize,
    lane: &MorselColumn,
    stride_is_bucket: bool,
) {
    #[inline]
    unsafe fn cell_ptr(ht: *mut zend_array, ci: usize, stride_is_bucket: bool) -> *mut zval {
        // SAFETY: Caller guarantees `ci < ht->nNumUsed`.
        unsafe {
            if stride_is_bucket {
                ptr::addr_of_mut!((*(*ht).arData.add(ci)).val)
            } else {
                (*ht).arData.cast::<zval>().add(ci)
            }
        }
    }

    #[inline]
    fn bm_valid(bm: Option<&[u8]>, ri: usize) -> bool {
        match bm {
            None => true,
            Some(bytes) => bytes
                .get(ri / 8)
                .map(|b| ((b >> (ri % 8)) & 1) != 0)
                .unwrap_or(false),
        }
    }

    // SAFETY: Each match arm writes `value` and `u1` into valid cell `zval` pointers.
    unsafe {
        match lane {
            MorselColumn::AllNull => {}
            MorselColumn::Int64 {
                valid_bitmap,
                values,
            } => {
                let mut vi = 0usize;
                let bm = valid_bitmap.as_deref();
                for (ri, &ht) in row_hts.iter().enumerate() {
                    if bm_valid(bm, ri) {
                        if let Some(&v) = values.get(vi) {
                            zval_set_long(cell_ptr(ht, ci, stride_is_bucket), v);
                        }
                        vi += 1;
                    }
                }
            }
            MorselColumn::Float64 {
                valid_bitmap,
                values,
            } => {
                let mut vi = 0usize;
                let bm = valid_bitmap.as_deref();
                for (ri, &ht) in row_hts.iter().enumerate() {
                    if bm_valid(bm, ri) {
                        if let Some(&v) = values.get(vi) {
                            zval_set_double(cell_ptr(ht, ci, stride_is_bucket), v);
                        }
                        vi += 1;
                    }
                }
            }
            MorselColumn::Bool { valid_bitmap, bits } => {
                let mut vi = 0usize;
                let bm = valid_bitmap.as_deref();
                for (ri, &ht) in row_hts.iter().enumerate() {
                    if bm_valid(bm, ri) {
                        if let Some(&byte) = bits.get(vi / 8) {
                            let b = ((byte >> (vi % 8)) & 1) != 0;
                            zval_set_bool(cell_ptr(ht, ci, stride_is_bucket), b);
                        }
                        vi += 1;
                    }
                }
            }
            MorselColumn::DictText {
                valid_bitmap,
                dict,
                codes,
            } => {
                let mut dict_zstrs: Vec<*mut zend_string> = Vec::with_capacity(dict.len());
                let mut ref_uses: Vec<u32> = vec![0; dict.len()];
                for entry in dict {
                    dict_zstrs.push(zstr_alloc_emalloc(entry.as_bytes()));
                }

                let mut vi = 0usize;
                let bm = valid_bitmap.as_deref();
                for (ri, &ht) in row_hts.iter().enumerate() {
                    if bm_valid(bm, ri) {
                        if let Some(&code_u8) = codes.get(vi) {
                            let idx = code_u8 as usize;
                            if let Some(&zstr) = dict_zstrs.get(idx) {
                                ref_uses[idx] += 1;
                                zval_set_zstr(cell_ptr(ht, ci, stride_is_bucket), zstr);
                            }
                        }
                        vi += 1;
                    }
                }

                for (zstr, uses) in dict_zstrs.into_iter().zip(ref_uses) {
                    if uses == 0 {
                        _efree(zstr.cast::<c_void>());
                    } else {
                        (*zstr).gc.refcount = uses;
                    }
                }
            }
            MorselColumn::Cells(cells) => {
                for (ri, &ht) in row_hts.iter().enumerate() {
                    if let Some(val) = cells.get(ri) {
                        if !matches!(val, Value::Null) {
                            value_into_zval(cell_ptr(ht, ci, stride_is_bucket), val);
                        }
                    }
                }
            }
        }
    }
}

/// Materializes a single row `(columns, values)` according to `shape`.
///
/// # Safety
/// Active PHP request.
pub unsafe fn materialize_single_row(
    columns: &[String],
    values: &[Value],
    shape: PhpRowShape,
    zv_out: *mut zval,
) {
    // SAFETY: Populates `zv_out` using Zend hash helpers.
    unsafe {
        match shape {
            PhpRowShape::Tuple => {
                let ht = _zend_new_array(values.len() as u32);
                for v in values {
                    let mut cell = zval {
                        value: zend_value { lval: 0 },
                        u1: u32::from(IS_NULL),
                        u2: 0,
                    };
                    value_into_zval(&mut cell, v);
                    zend_hash_next_index_insert(ht, &mut cell);
                }
                zval_set_array(zv_out, ht);
            }
            PhpRowShape::Both => {
                let ht = _zend_new_array((values.len() * 2) as u32);
                for (ci, v) in values.iter().enumerate() {
                    let mut cell_assoc = zval {
                        value: zend_value { lval: 0 },
                        u1: u32::from(IS_NULL),
                        u2: 0,
                    };
                    value_into_zval(&mut cell_assoc, v);
                    if let Some(col) = columns.get(ci) {
                        update_assoc_or_numeric_str_key(ht, col, &mut cell_assoc);
                    }
                    let mut cell_num = zval {
                        value: zend_value { lval: 0 },
                        u1: u32::from(IS_NULL),
                        u2: 0,
                    };
                    value_into_zval(&mut cell_num, v);
                    zend_hash_index_add_new(ht, ci as u64, &mut cell_num);
                }
                zval_set_array(zv_out, ht);
            }
            PhpRowShape::Map | PhpRowShape::KeyPair => {
                let ht = _zend_new_array(values.len() as u32);
                for (ci, v) in values.iter().enumerate() {
                    let mut cell = zval {
                        value: zend_value { lval: 0 },
                        u1: u32::from(IS_NULL),
                        u2: 0,
                    };
                    value_into_zval(&mut cell, v);
                    if let Some(col) = columns.get(ci) {
                        update_assoc_or_numeric_str_key(ht, col, &mut cell);
                    } else {
                        zend_hash_next_index_insert(ht, &mut cell);
                    }
                }
                zval_set_array(zv_out, ht);
            }
        }
    }
}

unsafe fn materialize_fallback_rows(
    columns: &[String],
    rows: &[Vec<Value>],
    shape: PhpRowShape,
) -> *mut zend_array {
    // SAFETY: Active PHP request.
    unsafe {
        let outer = _zend_new_array(rows.len() as u32);
        if shape == PhpRowShape::KeyPair {
            for r in rows {
                let mut val_zv = zval {
                    value: zend_value { lval: 0 },
                    u1: u32::from(IS_NULL),
                    u2: 0,
                };
                if let Some(v1) = r.get(1) {
                    value_into_zval(&mut val_zv, v1);
                }
                match r.first() {
                    Some(Value::Int(k)) => {
                        zend_hash_index_add_new(outer, *k as u64, &mut val_zv);
                    }
                    Some(Value::Text(s)) => {
                        update_assoc_or_numeric_str_key(outer, s, &mut val_zv);
                    }
                    Some(other) => {
                        let key_s = match other {
                            Value::Decimal(m, sc) => format_decimal(*m, *sc),
                            Value::Timestamp(ts) => format_unix_utc(*ts, true),
                            Value::Bool(b) => {
                                if *b {
                                    "1".into()
                                } else {
                                    "0".into()
                                }
                            }
                            Value::Float(f) => f.to_string(),
                            _ => String::new(),
                        };
                        update_assoc_or_numeric_str_key(outer, &key_s, &mut val_zv);
                    }
                    None => {}
                }
            }
            return outer;
        }

        for r in rows {
            let mut row_zv = zval {
                value: zend_value { lval: 0 },
                u1: u32::from(IS_NULL),
                u2: 0,
            };
            materialize_single_row(columns, r, shape, &mut row_zv);
            zend_hash_next_index_insert(outer, &mut row_zv);
        }
        outer
    }
}
