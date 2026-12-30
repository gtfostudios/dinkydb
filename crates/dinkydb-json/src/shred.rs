//! Path extraction, auto-shredding schema discovery, typed subcolumns, compact sparse variant
//! tail store, pushed-down predicate evaluation, and canonical JSON reconstruction.

use std::collections::{BTreeMap, HashMap};

use dinkydb_core::Value;
use dinkydb_json_tape::{Document, ParseOptions, ParsedNumber, TapeBuf, ValueKind, ValueRef};
use dinkydb_codec::columnar::alp::AlpBlock;
use dinkydb_codec::columnar::roaring::RoaringBitmap;
use dinkydb_codec::columnar::AdaptiveIntBlock;

use crate::codec::{
    adaptive_int_filter_range, adaptive_int_get, alp_get, decode_i64_flipped, encode_float_chunks,
    encode_i64_flipped, encode_int_chunks, write_json_float, write_json_string, CachedDictFsst,
    PresenceIndex, SUBCOL_BLOCK_ROWS,
};
use crate::error::JsonError;

/// Hard nesting depth limit enforced during both parsing and path extraction.
pub const MAX_DEPTH: usize = 64;

/// Configuration governing auto-shredding promotion and parsing safety limits.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ShredConfig {
    /// Minimum fraction of documents (`0.0..=1.0`) containing a non-null consistent scalar
    /// leaf path required to promote it to a typed compressed subcolumn.
    pub min_presence_ratio: f64,
    /// Maximum allowed JSON nesting depth (clamped to [`MAX_DEPTH`]).
    pub max_depth: usize,
    /// Maximum number of paths promoted to dedicated typed subcolumns.
    pub max_shredded_paths: usize,
}

impl Default for ShredConfig {
    fn default() -> Self {
        Self {
            min_presence_ratio: 0.10,
            max_depth: MAX_DEPTH,
            max_shredded_paths: 512,
        }
    }
}

/// Logical scalar type assigned to an auto-promoted subcolumn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShredType {
    Int,
    Float,
    Bool,
    Text,
}

/// Internal lossless scalar/leaf representation preserved across shredding and reconstruction.
#[derive(Debug, Clone, PartialEq)]
enum JsonScalar {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Float(f64),
    Text(String),
    /// Arrays, empty objects `{}`, or non-object root values stored as compact canonical JSON.
    RawJson(String),
}

impl JsonScalar {
    fn to_dinky_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(i) => Value::Int(*i),
            Self::Uint(u) => Value::Text(u.to_string()),
            Self::Float(f) => Value::Float(*f),
            Self::Text(s) => Value::Text(s.clone()),
            Self::RawJson(raw) => Value::Text(raw.clone()),
        }
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(i) => out.push_str(&i.to_string()),
            Self::Uint(u) => out.push_str(&u.to_string()),
            Self::Float(f) => write_json_float(*f, out),
            Self::Text(s) => write_json_string(s, out),
            Self::RawJson(raw) => out.push_str(raw),
        }
    }
}

/// Per-path type observation bitmask used during schema discovery.
#[derive(Debug, Default)]
struct PathStats {
    segments: Vec<String>,
    non_null_count: usize,
    saw_int: bool,
    saw_float: bool,
    saw_bool: bool,
    saw_text: bool,
    saw_other: bool,
    /// Keeps track of the first row this path was seen so candidate promotion order is stable.
    first_seen_order: usize,
}

impl PathStats {
    fn observe(&mut self, val: &JsonScalar) {
        match val {
            JsonScalar::Null => {}
            JsonScalar::Int(_) => {
                self.non_null_count += 1;
                self.saw_int = true;
            }
            JsonScalar::Float(_) => {
                self.non_null_count += 1;
                self.saw_float = true;
            }
            JsonScalar::Bool(_) => {
                self.non_null_count += 1;
                self.saw_bool = true;
            }
            JsonScalar::Text(_) => {
                self.non_null_count += 1;
                self.saw_text = true;
            }
            JsonScalar::Uint(_) | JsonScalar::RawJson(_) => {
                self.non_null_count += 1;
                self.saw_other = true;
            }
        }
    }

    fn consistent_type(&self) -> Option<ShredType> {
        if self.non_null_count == 0 || self.saw_other {
            return None;
        }
        let kinds = usize::from(self.saw_int)
            + usize::from(self.saw_float)
            + usize::from(self.saw_bool)
            + usize::from(self.saw_text);
        if kinds != 1 {
            return None;
        }
        if self.saw_int {
            Some(ShredType::Int)
        } else if self.saw_float {
            Some(ShredType::Float)
        } else if self.saw_bool {
            Some(ShredType::Bool)
        } else {
            Some(ShredType::Text)
        }
    }
}

enum TypedColumnData {
    Int(Vec<AdaptiveIntBlock>),
    Bool(Vec<AdaptiveIntBlock>),
    Float(Vec<AlpBlock>),
    Text(CachedDictFsst),
}

impl TypedColumnData {
    fn shred_type(&self) -> ShredType {
        match self {
            Self::Int(_) => ShredType::Int,
            Self::Bool(_) => ShredType::Bool,
            Self::Float(_) => ShredType::Float,
            Self::Text(_) => ShredType::Text,
        }
    }

    fn get_scalar(&self, dense_idx: usize) -> Option<JsonScalar> {
        match self {
            Self::Int(chunks) => {
                let ci = dense_idx / SUBCOL_BLOCK_ROWS;
                let li = dense_idx % SUBCOL_BLOCK_ROWS;
                let u = adaptive_int_get(chunks.get(ci)?, li)?;
                Some(JsonScalar::Int(decode_i64_flipped(u)))
            }
            Self::Bool(chunks) => {
                let ci = dense_idx / SUBCOL_BLOCK_ROWS;
                let li = dense_idx % SUBCOL_BLOCK_ROWS;
                let u = adaptive_int_get(chunks.get(ci)?, li)?;
                Some(JsonScalar::Bool(decode_i64_flipped(u) != 0))
            }
            Self::Float(chunks) => {
                let ci = dense_idx / SUBCOL_BLOCK_ROWS;
                let li = dense_idx % SUBCOL_BLOCK_ROWS;
                let f = alp_get(chunks.get(ci)?, li)?;
                Some(JsonScalar::Float(f))
            }
            Self::Text(col) => col.get(dense_idx).map(JsonScalar::Text),
        }
    }

    fn size_bytes(&self) -> usize {
        match self {
            Self::Int(chunks) | Self::Bool(chunks) => {
                chunks.iter().map(AdaptiveIntBlock::size_bytes).sum()
            }
            Self::Float(chunks) => chunks.iter().map(AlpBlock::size_bytes).sum(),
            Self::Text(col) => col.size_bytes(),
        }
    }
}

struct Subcolumn {
    path: String,
    segments: Vec<String>,
    presence: PresenceIndex,
    null_mask: RoaringBitmap,
    data: TypedColumnData,
}

impl Subcolumn {
    fn get_scalar(&self, row_id: u32) -> Option<JsonScalar> {
        if let Some(dense_idx) = self.presence.rank_of(row_id) {
            return self.data.get_scalar(dense_idx);
        }
        if self.null_mask.contains(row_id) {
            return Some(JsonScalar::Null);
        }
        None
    }

    fn filter_range_i64_dense(&self, lo: i64, hi: i64) -> Vec<u32> {
        let TypedColumnData::Int(ref chunks) = self.data else {
            return Vec::new();
        };
        if lo > hi {
            return Vec::new();
        }
        let u_lo = encode_i64_flipped(lo);
        let u_hi = encode_i64_flipped(hi);
        let mut dense = Vec::new();
        for (ci, blk) in chunks.iter().enumerate() {
            let base = (ci * SUBCOL_BLOCK_ROWS) as u32;
            for local in adaptive_int_filter_range(blk, u_lo, u_hi) {
                dense.push(base + local);
            }
        }
        dense
    }

    fn filter_bool_dense(&self, target: bool) -> Vec<u32> {
        let TypedColumnData::Bool(ref chunks) = self.data else {
            return Vec::new();
        };
        let encoded = encode_i64_flipped(i64::from(target));
        let mut dense = Vec::new();
        for (ci, blk) in chunks.iter().enumerate() {
            let base = (ci * SUBCOL_BLOCK_ROWS) as u32;
            for local in adaptive_int_filter_range(blk, encoded, encoded) {
                dense.push(base + local);
            }
        }
        dense
    }

    fn filter_eq_f64_dense(&self, target: f64) -> Vec<u32> {
        let TypedColumnData::Float(ref chunks) = self.data else {
            return Vec::new();
        };
        let mut dense = Vec::new();
        for (ci, blk) in chunks.iter().enumerate() {
            let base = (ci * SUBCOL_BLOCK_ROWS) as u32;
            let vals = blk.decode_all();
            for (li, &v) in vals.iter().enumerate() {
                if v == target {
                    dense.push(base + li as u32);
                }
            }
        }
        dense
    }

    fn size_bytes(&self) -> usize {
        self.path.len()
            + self.segments.iter().map(String::len).sum::<usize>()
            + self.presence.size_bytes()
            + self.null_mask.size_bytes()
            + self.data.size_bytes()
            + 32
    }
}

struct SparsePathMeta {
    path: String,
    segments: Vec<String>,
    present: RoaringBitmap,
}

/// Compressed columnar fallback store for rare, polymorphic, array, empty-object, and
/// non-object-root entries so zero data is ever lost during auto-shredding.
struct SparseStore {
    paths: Vec<SparsePathMeta>,
    path_lookup: HashMap<String, u32>,
    row_has_sparse: RoaringBitmap,
    /// Sorted ascending row IDs that own at least one entry in the parallel compressed arrays.
    active_rows: Vec<u32>,
    active_offsets: Vec<u32>,
    /// Per-entry parallel columns (ordered by `(row_id, path_id)`).
    entry_path_ids: Vec<AdaptiveIntBlock>,
    entry_tags: Vec<AdaptiveIntBlock>,
    entry_payload_idxs: Vec<AdaptiveIntBlock>,
    /// Typed value pools referenced by `entry_payload_idxs`.
    ints: Vec<AdaptiveIntBlock>,
    uints: Vec<AdaptiveIntBlock>,
    floats: Vec<AlpBlock>,
    texts: CachedDictFsst,
    raw_jsons: CachedDictFsst,
    /// Rows whose root JSON document was not an object (value stored verbatim).
    non_object_rows: RoaringBitmap,
    non_object_active: Vec<u32>,
    non_object_jsons: CachedDictFsst,
}

const TAG_NULL: u64 = 0;
const TAG_BOOL_FALSE: u64 = 1;
const TAG_BOOL_TRUE: u64 = 2;
const TAG_INT: u64 = 3;
const TAG_UINT: u64 = 4;
const TAG_FLOAT: u64 = 5;
const TAG_TEXT: u64 = 6;
const TAG_RAW_JSON: u64 = 7;

impl SparseStore {
    fn build(
        mut entries: Vec<(u32, String, Vec<String>, JsonScalar)>,
        mut non_object_roots: Vec<(u32, String)>,
    ) -> Self {
        entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        non_object_roots.sort_unstable_by_key(|&(row_id, _)| row_id);

        let mut paths: Vec<SparsePathMeta> = Vec::new();
        let mut path_lookup: HashMap<String, u32> = HashMap::new();
        let mut row_has_sparse = RoaringBitmap::new();
        let mut active_rows = Vec::new();
        let mut active_offsets = Vec::new();

        let mut raw_path_ids = Vec::with_capacity(entries.len());
        let mut raw_tags = Vec::with_capacity(entries.len());
        let mut raw_payload_idxs = Vec::with_capacity(entries.len());

        let mut ints = Vec::new();
        let mut uints = Vec::new();
        let mut floats = Vec::new();
        let mut texts: Vec<String> = Vec::new();
        let mut raw_jsons: Vec<String> = Vec::new();

        for (row_id, path, segments, val) in entries {
            let pid = if let Some(&id) = path_lookup.get(&path) {
                id
            } else {
                let id = paths.len() as u32;
                path_lookup.insert(path.clone(), id);
                paths.push(SparsePathMeta {
                    path,
                    segments,
                    present: RoaringBitmap::new(),
                });
                id
            };
            paths[pid as usize].present.insert(row_id);
            row_has_sparse.insert(row_id);

            if active_rows.last().copied() != Some(row_id) {
                active_rows.push(row_id);
                active_offsets.push(raw_path_ids.len() as u32);
            }

            let (tag, payload_idx) = match val {
                JsonScalar::Null => (TAG_NULL, 0u64),
                JsonScalar::Bool(false) => (TAG_BOOL_FALSE, 0u64),
                JsonScalar::Bool(true) => (TAG_BOOL_TRUE, 0u64),
                JsonScalar::Int(v) => {
                    let idx = ints.len() as u64;
                    ints.push(encode_i64_flipped(v));
                    (TAG_INT, idx)
                }
                JsonScalar::Uint(v) => {
                    let idx = uints.len() as u64;
                    uints.push(v);
                    (TAG_UINT, idx)
                }
                JsonScalar::Float(v) => {
                    let idx = floats.len() as u64;
                    floats.push(v);
                    (TAG_FLOAT, idx)
                }
                JsonScalar::Text(s) => {
                    let idx = texts.len() as u64;
                    texts.push(s);
                    (TAG_TEXT, idx)
                }
                JsonScalar::RawJson(raw) => {
                    let idx = raw_jsons.len() as u64;
                    raw_jsons.push(raw);
                    (TAG_RAW_JSON, idx)
                }
            };
            raw_path_ids.push(u64::from(pid));
            raw_tags.push(tag);
            raw_payload_idxs.push(payload_idx);
        }
        active_offsets.push(raw_path_ids.len() as u32);

        row_has_sparse.run_optimize();
        for p in &mut paths {
            p.present.run_optimize();
        }

        let mut non_object_rows = RoaringBitmap::new();
        let mut non_object_active = Vec::with_capacity(non_object_roots.len());
        let mut non_obj_strs = Vec::with_capacity(non_object_roots.len());
        for (row_id, raw) in non_object_roots {
            non_object_rows.insert(row_id);
            non_object_active.push(row_id);
            non_obj_strs.push(raw);
        }
        non_object_rows.run_optimize();

        let text_refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        let raw_refs: Vec<&str> = raw_jsons.iter().map(String::as_str).collect();
        let non_obj_refs: Vec<&str> = non_obj_strs.iter().map(String::as_str).collect();

        Self {
            paths,
            path_lookup,
            row_has_sparse,
            active_rows,
            active_offsets,
            entry_path_ids: encode_int_chunks(&raw_path_ids),
            entry_tags: encode_int_chunks(&raw_tags),
            entry_payload_idxs: encode_int_chunks(&raw_payload_idxs),
            ints: encode_int_chunks(&ints),
            uints: encode_int_chunks(&uints),
            floats: encode_float_chunks(&floats),
            texts: if text_refs.is_empty() {
                CachedDictFsst::empty()
            } else {
                CachedDictFsst::encode(&text_refs)
            },
            raw_jsons: if raw_refs.is_empty() {
                CachedDictFsst::empty()
            } else {
                CachedDictFsst::encode(&raw_refs)
            },
            non_object_rows,
            non_object_active,
            non_object_jsons: if non_obj_refs.is_empty() {
                CachedDictFsst::empty()
            } else {
                CachedDictFsst::encode(&non_obj_refs)
            },
        }
    }

    fn read_entry_scalar(&self, entry_idx: usize) -> Option<JsonScalar> {
        let ci = entry_idx / SUBCOL_BLOCK_ROWS;
        let li = entry_idx % SUBCOL_BLOCK_ROWS;
        let tag = adaptive_int_get(self.entry_tags.get(ci)?, li)?;
        let pidx = adaptive_int_get(self.entry_payload_idxs.get(ci)?, li)? as usize;
        match tag {
            TAG_NULL => Some(JsonScalar::Null),
            TAG_BOOL_FALSE => Some(JsonScalar::Bool(false)),
            TAG_BOOL_TRUE => Some(JsonScalar::Bool(true)),
            TAG_INT => {
                let u = adaptive_int_get(
                    self.ints.get(pidx / SUBCOL_BLOCK_ROWS)?,
                    pidx % SUBCOL_BLOCK_ROWS,
                )?;
                Some(JsonScalar::Int(decode_i64_flipped(u)))
            }
            TAG_UINT => {
                let u = adaptive_int_get(
                    self.uints.get(pidx / SUBCOL_BLOCK_ROWS)?,
                    pidx % SUBCOL_BLOCK_ROWS,
                )?;
                Some(JsonScalar::Uint(u))
            }
            TAG_FLOAT => {
                let f = alp_get(
                    self.floats.get(pidx / SUBCOL_BLOCK_ROWS)?,
                    pidx % SUBCOL_BLOCK_ROWS,
                )?;
                Some(JsonScalar::Float(f))
            }
            TAG_TEXT => self.texts.get(pidx).map(JsonScalar::Text),
            TAG_RAW_JSON => self.raw_jsons.get(pidx).map(JsonScalar::RawJson),
            _ => None,
        }
    }

    fn read_entry_path_id(&self, entry_idx: usize) -> Option<u32> {
        let ci = entry_idx / SUBCOL_BLOCK_ROWS;
        let li = entry_idx % SUBCOL_BLOCK_ROWS;
        adaptive_int_get(self.entry_path_ids.get(ci)?, li).map(|v| v as u32)
    }

    fn row_entry_range(&self, row_id: u32) -> Option<std::ops::Range<usize>> {
        if !self.row_has_sparse.contains(row_id) {
            return None;
        }
        let pos = self.active_rows.binary_search(&row_id).ok()?;
        let start = self.active_offsets[pos] as usize;
        let end = self.active_offsets[pos + 1] as usize;
        Some(start..end)
    }

    fn get_path_scalar(&self, row_id: u32, path: &str) -> Option<JsonScalar> {
        let &pid = self.path_lookup.get(path)?;
        if !self.paths[pid as usize].present.contains(row_id) {
            return None;
        }
        let range = self.row_entry_range(row_id)?;
        // Binary search on `entry_path_ids` inside the row's sorted slice.
        let mut lo = range.start;
        let mut hi = range.end;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let cur = self.read_entry_path_id(mid)?;
            if cur == pid {
                return self.read_entry_scalar(mid);
            } else if cur < pid {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        None
    }

    fn get_non_object_root(&self, row_id: u32) -> Option<String> {
        if !self.non_object_rows.contains(row_id) {
            return None;
        }
        let pos = self.non_object_active.binary_search(&row_id).ok()?;
        self.non_object_jsons.get(pos)
    }

    fn collect_row_entries<'a>(&'a self, row_id: u32, out: &mut Vec<(&'a [String], JsonScalar)>) {
        let Some(range) = self.row_entry_range(row_id) else {
            return;
        };
        for entry_idx in range {
            if let (Some(pid), Some(val)) = (
                self.read_entry_path_id(entry_idx),
                self.read_entry_scalar(entry_idx),
            ) {
                out.push((self.paths[pid as usize].segments.as_slice(), val));
            }
        }
    }

    fn filter_path<F>(&self, path: &str, mut pred: F) -> Vec<u32>
    where
        F: FnMut(&JsonScalar) -> bool,
    {
        let Some(&pid) = self.path_lookup.get(path) else {
            return Vec::new();
        };
        let meta = &self.paths[pid as usize];
        let mut out = Vec::new();
        for &row_id in &self.active_rows {
            if !meta.present.contains(row_id) {
                continue;
            }
            if let Some(val) = self.get_path_scalar(row_id, path) {
                if pred(&val) {
                    out.push(row_id);
                }
            }
        }
        out
    }

    fn filter_path_bitmap<F>(&self, path: &str, pred: F) -> RoaringBitmap
    where
        F: FnMut(&JsonScalar) -> bool,
    {
        let mut bm = RoaringBitmap::new();
        for r in self.filter_path(path, pred) {
            bm.insert(r);
        }
        bm.run_optimize();
        bm
    }

    fn size_bytes(&self) -> usize {
        let path_meta: usize = self
            .paths
            .iter()
            .map(|p| {
                p.path.len()
                    + p.segments.iter().map(String::len).sum::<usize>()
                    + p.present.size_bytes()
                    + 16
            })
            .sum();
        let entry_bytes: usize = self
            .entry_path_ids
            .iter()
            .chain(&self.entry_tags)
            .chain(&self.entry_payload_idxs)
            .chain(&self.ints)
            .chain(&self.uints)
            .map(AdaptiveIntBlock::size_bytes)
            .sum();
        let float_bytes: usize = self.floats.iter().map(AlpBlock::size_bytes).sum();
        path_meta
            + self.row_has_sparse.size_bytes()
            + (self.active_rows.len() + self.active_offsets.len() + self.non_object_active.len())
                * 4
            + entry_bytes
            + float_bytes
            + self.texts.size_bytes()
            + self.raw_jsons.size_bytes()
            + self.non_object_rows.size_bytes()
            + self.non_object_jsons.size_bytes()
    }
}

/// Auto-shredded subcolumnar JSONB store backed by `dinkydb-json-tape` and `dinkydb_codec::columnar`.
pub struct ShreddedJsonColumn {
    row_count: usize,
    raw_bytes: usize,
    subcolumns: Vec<Subcolumn>,
    subcol_lookup: HashMap<String, usize>,
    sparse: SparseStore,
}

impl ShreddedJsonColumn {
    /// Parses `docs` via `dinkydb_json_tape` (with depth cap `<= MAX_DEPTH`), discovers hot consistent
    /// scalar paths, shreds them into compressed typed subcolumns, and retains all remaining
    /// fields losslessly inside the compact sparse variant store.
    pub fn from_json_docs(docs: &[&str], config: ShredConfig) -> Result<Self, JsonError> {
        // 1. Validate configuration and build hardened parser limits.
        if !(0.0..=1.0).contains(&config.min_presence_ratio) || config.min_presence_ratio.is_nan() {
            return Err(JsonError::InvalidConfig(
                "min_presence_ratio must be in [0.0, 1.0]",
            ));
        }
        let max_depth = config.max_depth.clamp(1, MAX_DEPTH);
        let mut opts = ParseOptions::strict();
        opts.limits.max_depth = max_depth;

        let row_count = docs.len();
        let raw_bytes: usize = docs.iter().map(|s| s.len()).sum();

        // 2. Parse all documents using a single reusable `TapeBuf` and extract flattened leaves.
        let mut tape = TapeBuf::new();
        let mut stats: HashMap<String, PathStats> = HashMap::new();
        let mut doc_leaves: Vec<Vec<(String, JsonScalar)>> = Vec::with_capacity(row_count);
        let mut non_object_roots: Vec<(u32, String)> = Vec::new();
        let mut seen_order = 0usize;

        for (row_idx, &doc_str) in docs.iter().enumerate() {
            let root = tape.parse_into(doc_str, opts)?;
            if root.kind() != ValueKind::Object {
                non_object_roots.push((row_idx as u32, root.to_json(false)));
                doc_leaves.push(Vec::new());
                continue;
            }
            let mut leaves: Vec<(String, Vec<String>, JsonScalar)> = Vec::new();
            extract_object_leaves(&root, max_depth, &mut leaves)?;

            // Deduplicate duplicate keys within the same document (last write wins).
            let mut dedup: HashMap<String, usize> = HashMap::with_capacity(leaves.len());
            let mut clean: Vec<(String, Vec<String>, JsonScalar)> =
                Vec::with_capacity(leaves.len());
            for (path, segs, val) in leaves {
                if let Some(&pos) = dedup.get(&path) {
                    clean[pos] = (path, segs, val);
                } else {
                    dedup.insert(path.clone(), clean.len());
                    clean.push((path, segs, val));
                }
            }

            let mut row_items = Vec::with_capacity(clean.len());
            for (path, segs, val) in clean {
                let st = stats.entry(path.clone()).or_insert_with(|| {
                    let order = seen_order;
                    seen_order += 1;
                    PathStats {
                        segments: segs,
                        first_seen_order: order,
                        ..PathStats::default()
                    }
                });
                st.observe(&val);
                row_items.push((path, val));
            }
            doc_leaves.push(row_items);
        }

        // 3. Auto-classify hot consistent scalar paths for promotion to typed subcolumns.
        let min_count = if row_count == 0 {
            usize::MAX
        } else {
            ((row_count as f64) * config.min_presence_ratio).ceil() as usize
        };
        let mut promoted_candidates: Vec<(String, ShredType, usize, usize)> = stats
            .iter()
            .filter_map(|(path, st)| {
                let ty = st.consistent_type()?;
                if st.non_null_count >= min_count && st.non_null_count > 0 {
                    Some((path.clone(), ty, st.non_null_count, st.first_seen_order))
                } else {
                    None
                }
            })
            .collect();
        // Sort by frequency desc, then deterministic path order.
        promoted_candidates.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
        promoted_candidates.truncate(config.max_shredded_paths);
        // Keep final subcolumn ordering deterministic by path name.
        promoted_candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut subcol_lookup: HashMap<String, usize> =
            HashMap::with_capacity(promoted_candidates.len());
        let mut promoted_types: Vec<ShredType> = Vec::with_capacity(promoted_candidates.len());
        let mut promoted_metas: Vec<(String, Vec<String>)> =
            Vec::with_capacity(promoted_candidates.len());
        let mut present_maps: Vec<RoaringBitmap> = Vec::with_capacity(promoted_candidates.len());
        let mut null_maps: Vec<RoaringBitmap> = Vec::with_capacity(promoted_candidates.len());

        let mut int_cols: Vec<Vec<u64>> = Vec::new();
        let mut bool_cols: Vec<Vec<u64>> = Vec::new();
        let mut float_cols: Vec<Vec<f64>> = Vec::new();
        let mut text_cols: Vec<Vec<String>> = Vec::new();
        let mut pool_slot: Vec<usize> = Vec::with_capacity(promoted_candidates.len());

        for (i, (path, ty, count, _)) in promoted_candidates.into_iter().enumerate() {
            subcol_lookup.insert(path.clone(), i);
            let segs = stats
                .get(&path)
                .map(|s| s.segments.clone())
                .unwrap_or_default();
            promoted_metas.push((path, segs));
            promoted_types.push(ty);
            present_maps.push(RoaringBitmap::new());
            null_maps.push(RoaringBitmap::new());
            let slot = match ty {
                ShredType::Int => {
                    let s = int_cols.len();
                    int_cols.push(Vec::with_capacity(count));
                    s
                }
                ShredType::Bool => {
                    let s = bool_cols.len();
                    bool_cols.push(Vec::with_capacity(count));
                    s
                }
                ShredType::Float => {
                    let s = float_cols.len();
                    float_cols.push(Vec::with_capacity(count));
                    s
                }
                ShredType::Text => {
                    let s = text_cols.len();
                    text_cols.push(Vec::with_capacity(count));
                    s
                }
            };
            pool_slot.push(slot);
        }

        // 4. Route every extracted leaf into either its promoted subcolumn or the sparse store.
        let mut sparse_entries: Vec<(u32, String, Vec<String>, JsonScalar)> = Vec::new();
        for (row_idx, row_items) in doc_leaves.into_iter().enumerate() {
            let row_id = row_idx as u32;
            for (path, val) in row_items {
                if let Some(&col_idx) = subcol_lookup.get(&path) {
                    if matches!(val, JsonScalar::Null) {
                        null_maps[col_idx].insert(row_id);
                        continue;
                    }
                    present_maps[col_idx].insert(row_id);
                    let slot = pool_slot[col_idx];
                    match (promoted_types[col_idx], val) {
                        (ShredType::Int, JsonScalar::Int(v)) => {
                            int_cols[slot].push(encode_i64_flipped(v));
                        }
                        (ShredType::Bool, JsonScalar::Bool(b)) => {
                            bool_cols[slot].push(encode_i64_flipped(i64::from(b)));
                        }
                        (ShredType::Float, JsonScalar::Float(f)) => {
                            float_cols[slot].push(f);
                        }
                        (ShredType::Text, JsonScalar::Text(s)) => {
                            text_cols[slot].push(s);
                        }
                        _ => {}
                    }
                } else {
                    let segs = stats
                        .get(&path)
                        .map(|s| s.segments.clone())
                        .unwrap_or_default();
                    sparse_entries.push((row_id, path, segs, val));
                }
            }
        }

        // 5. Compress each promoted subcolumn using `dinkydb_codec::columnar` codecs.
        let mut subcolumns = Vec::with_capacity(promoted_metas.len());
        for (i, ((path, segments), (present_bm, mut null_bm))) in promoted_metas
            .into_iter()
            .zip(present_maps.into_iter().zip(null_maps))
            .enumerate()
        {
            null_bm.run_optimize();
            let presence = PresenceIndex::from_bitmap(row_count, present_bm);
            let slot = pool_slot[i];
            let data = match promoted_types[i] {
                ShredType::Int => TypedColumnData::Int(encode_int_chunks(&int_cols[slot])),
                ShredType::Bool => TypedColumnData::Bool(encode_int_chunks(&bool_cols[slot])),
                ShredType::Float => TypedColumnData::Float(encode_float_chunks(&float_cols[slot])),
                ShredType::Text => {
                    let refs: Vec<&str> = text_cols[slot].iter().map(String::as_str).collect();
                    TypedColumnData::Text(CachedDictFsst::encode(&refs))
                }
            };
            subcolumns.push(Subcolumn {
                path,
                segments,
                presence,
                null_mask: null_bm,
                data,
            });
        }

        let sparse = SparseStore::build(sparse_entries, non_object_roots);
        Ok(Self {
            row_count,
            raw_bytes,
            subcolumns,
            subcol_lookup,
            sparse,
        })
    }

    /// Number of JSON documents stored in this column.
    #[inline]
    pub fn row_count(&self) -> usize {
        self.row_count
    }

    /// Lists all auto-promoted typed subcolumns and their inferred [`ShredType`].
    pub fn shredded_paths(&self) -> Vec<(&str, ShredType)> {
        self.subcolumns
            .iter()
            .map(|c| (c.path.as_str(), c.data.shred_type()))
            .collect()
    }

    /// Total byte size of the original input JSON documents.
    #[inline]
    pub fn raw_bytes(&self) -> usize {
        self.raw_bytes
    }

    /// Total compressed byte size across promoted subcolumns, presence masks, and sparse tail.
    pub fn encoded_bytes(&self) -> usize {
        let sub_bytes: usize = self.subcolumns.iter().map(Subcolumn::size_bytes).sum();
        sub_bytes + self.sparse.size_bytes()
    }

    /// Compression ratio (`raw_bytes / encoded_bytes`), returning `0.0` when empty.
    pub fn compression_ratio(&self) -> f64 {
        let enc = self.encoded_bytes();
        if self.raw_bytes == 0 || enc == 0 {
            0.0
        } else {
            self.raw_bytes as f64 / enc as f64
        }
    }

    /// Extracts the value at dotted `path` for `row_id` without parsing JSON.
    pub fn extract_path(&self, row_id: usize, path: &str) -> Option<Value> {
        if row_id >= self.row_count {
            return None;
        }
        let r = row_id as u32;
        if let Some(&col_idx) = self.subcol_lookup.get(path) {
            return self.subcolumns[col_idx]
                .get_scalar(r)
                .map(|s| s.to_dinky_value());
        }
        self.sparse
            .get_path_scalar(r, path)
            .map(|s| s.to_dinky_value())
    }

    /// Returns row IDs where `path` equals string `target` (zero JSON parsing).
    pub fn filter_path_eq_text(&self, path: &str, target: &str) -> Vec<u32> {
        if let Some(&col_idx) = self.subcol_lookup.get(path) {
            let sub = &self.subcolumns[col_idx];
            let TypedColumnData::Text(ref col) = sub.data else {
                return Vec::new();
            };
            let dense = col.filter_eq(target);
            return sub.presence.map_dense_to_rows(&dense);
        }
        self.sparse
            .filter_path(path, |v| matches!(v, JsonScalar::Text(s) if s == target))
    }

    /// Returns row IDs where `path` is an integer within inclusive `[lo, hi]` (zero JSON parsing).
    pub fn filter_path_range_i64(&self, path: &str, lo: i64, hi: i64) -> Vec<u32> {
        if lo > hi {
            return Vec::new();
        }
        if let Some(&col_idx) = self.subcol_lookup.get(path) {
            let sub = &self.subcolumns[col_idx];
            let dense = sub.filter_range_i64_dense(lo, hi);
            return sub.presence.map_dense_to_rows(&dense);
        }
        self.sparse.filter_path(
            path,
            |v| matches!(v, JsonScalar::Int(i) if *i >= lo && *i <= hi),
        )
    }

    /// Returns row IDs where text `path` matches SQL `LIKE` `pattern` (`%` = any 0+ bytes,
    /// `_` = any 1 byte), hitting `DictFsstBlock::filter_like` directly on promoted columns.
    pub fn filter_path_like_text(&self, path: &str, pattern: &str) -> Vec<u32> {
        if let Some(&col_idx) = self.subcol_lookup.get(path) {
            let sub = &self.subcolumns[col_idx];
            let TypedColumnData::Text(ref col) = sub.data else {
                return Vec::new();
            };
            let dense = col.filter_like(pattern);
            return sub.presence.map_dense_to_rows(&dense);
        }
        let pat = pattern.as_bytes();
        self.sparse.filter_path(
            path,
            |v| matches!(v, JsonScalar::Text(s) if sql_like_bytes(s.as_bytes(), pat)),
        )
    }

    /// Evaluates JSONB containment (`doc @> probe_json`) by intersecting pushed-down subcolumn
    /// match bitmaps before touching any sparse array/object tail entries.
    pub fn filter_contains(&self, probe_json: &str) -> Result<Vec<u32>, JsonError> {
        let mut opts = ParseOptions::strict();
        opts.limits.max_depth = MAX_DEPTH;
        let doc = Document::parse_with_options(probe_json, opts)?;
        let root = doc.root();

        if root.kind() != ValueKind::Object {
            let mut matches = Vec::new();
            for &row_id in &self.sparse.non_object_active {
                if let Some(raw) = self.sparse.get_non_object_root(row_id) {
                    let row_doc = Document::parse_with_options(&raw, opts)?;
                    if value_contains(&row_doc.root(), &root, 0) {
                        matches.push(row_id);
                    }
                }
            }
            return Ok(matches);
        }

        // Start with all JSON-object rows (exclude any non-object roots).
        let mut acc = RoaringBitmap::new();
        for r in 0..self.row_count as u32 {
            if !self.sparse.non_object_rows.contains(r) {
                acc.insert(r);
            }
        }
        acc.run_optimize();

        if root.is_empty() {
            return Ok(bitmap_to_vec(&acc));
        }

        let mut leaves: Vec<(String, Vec<String>, JsonScalar)> = Vec::new();
        extract_object_leaves(&root, MAX_DEPTH, &mut leaves)?;

        // Intersect all scalar leaf constraints first so array checks run on the smallest candidate set.
        let mut array_checks: Vec<(String, String)> = Vec::new();
        let mut empty_obj_checks: Vec<String> = Vec::new();

        for (path, _segs, val) in leaves {
            if acc.is_empty() {
                return Ok(Vec::new());
            }
            match val {
                JsonScalar::RawJson(raw) if raw == "{}" => {
                    empty_obj_checks.push(path);
                }
                JsonScalar::RawJson(raw) => {
                    array_checks.push((path, raw));
                }
                scalar => {
                    let bm = self.match_scalar_bitmap(&path, &scalar);
                    acc = acc.intersect(&bm);
                }
            }
        }

        if acc.is_empty() {
            return Ok(Vec::new());
        }

        // Verify empty-object containment (`{"meta": {}}` matches any object at `"meta"`).
        for prefix in &empty_obj_checks {
            let obj_bm = self.rows_with_object_at(prefix);
            acc = acc.intersect(&obj_bm);
            if acc.is_empty() {
                return Ok(Vec::new());
            }
        }

        if array_checks.is_empty() {
            return Ok(bitmap_to_vec(&acc));
        }

        // Parse and verify array containment only for rows surviving all scalar bitmap intersections.
        let candidates = bitmap_to_vec(&acc);
        let mut parsed_probes = Vec::with_capacity(array_checks.len());
        for (path, raw) in &array_checks {
            let probe_doc = Document::parse_with_options(raw, opts)?;
            parsed_probes.push((path.as_str(), probe_doc));
        }

        let mut out = Vec::new();
        for row_id in candidates {
            let mut ok = true;
            for (path, probe_doc) in &parsed_probes {
                let Some(JsonScalar::RawJson(doc_raw)) = self.sparse.get_path_scalar(row_id, path)
                else {
                    ok = false;
                    break;
                };
                let doc_arr = Document::parse_with_options(&doc_raw, opts)?;
                if !value_contains(&doc_arr.root(), &probe_doc.root(), 0) {
                    ok = false;
                    break;
                }
            }
            if ok {
                out.push(row_id);
            }
        }
        Ok(out)
    }

    /// Reconstructs the canonical compact JSON representation for `row_id` by merging promoted
    /// subcolumn values with sparse variant tail entries. Returns `""` if `row_id >= row_count()`.
    pub fn reconstruct_doc(&self, row_id: usize) -> String {
        if row_id >= self.row_count {
            return String::new();
        }
        let r = row_id as u32;
        if let Some(raw) = self.sparse.get_non_object_root(r) {
            return raw;
        }

        let mut root = ObjNode::default();
        for sub in &self.subcolumns {
            if let Some(val) = sub.get_scalar(r) {
                root.insert(&sub.segments, val);
            }
        }
        let mut sparse_items = Vec::new();
        self.sparse.collect_row_entries(r, &mut sparse_items);
        for (segs, val) in sparse_items {
            root.insert(segs, val);
        }

        let mut out = String::with_capacity(128);
        root.write_json(&mut out);
        out
    }

    fn match_scalar_bitmap(&self, path: &str, scalar: &JsonScalar) -> RoaringBitmap {
        if let Some(&col_idx) = self.subcol_lookup.get(path) {
            let sub = &self.subcolumns[col_idx];
            return match scalar {
                JsonScalar::Null => sub.null_mask.clone(),
                JsonScalar::Bool(b) => {
                    let dense = sub.filter_bool_dense(*b);
                    sub.presence.map_dense_to_bitmap(&dense)
                }
                JsonScalar::Int(v) => match sub.data {
                    TypedColumnData::Int(_) => {
                        let dense = sub.filter_range_i64_dense(*v, *v);
                        sub.presence.map_dense_to_bitmap(&dense)
                    }
                    TypedColumnData::Float(_) => {
                        let dense = sub.filter_eq_f64_dense(*v as f64);
                        sub.presence.map_dense_to_bitmap(&dense)
                    }
                    _ => RoaringBitmap::new(),
                },
                JsonScalar::Float(f) => match sub.data {
                    TypedColumnData::Float(_) => {
                        let dense = sub.filter_eq_f64_dense(*f);
                        sub.presence.map_dense_to_bitmap(&dense)
                    }
                    TypedColumnData::Int(_) if f.is_finite() && f.fract() == 0.0 => {
                        if *f >= i64::MIN as f64 && *f < 9223372036854775808.0 {
                            let v = *f as i64;
                            let dense = sub.filter_range_i64_dense(v, v);
                            sub.presence.map_dense_to_bitmap(&dense)
                        } else {
                            RoaringBitmap::new()
                        }
                    }
                    _ => RoaringBitmap::new(),
                },
                JsonScalar::Text(t) => {
                    let TypedColumnData::Text(ref col) = sub.data else {
                        return RoaringBitmap::new();
                    };
                    let dense = col.filter_eq(t);
                    sub.presence.map_dense_to_bitmap(&dense)
                }
                JsonScalar::Uint(u) => match sub.data {
                    TypedColumnData::Int(_) => match i64::try_from(*u) {
                        Ok(v) => {
                            let dense = sub.filter_range_i64_dense(v, v);
                            sub.presence.map_dense_to_bitmap(&dense)
                        }
                        Err(_) => RoaringBitmap::new(),
                    },
                    TypedColumnData::Float(_) => {
                        let dense = sub.filter_eq_f64_dense(*u as f64);
                        sub.presence.map_dense_to_bitmap(&dense)
                    }
                    _ => RoaringBitmap::new(),
                },
                JsonScalar::RawJson(_) => RoaringBitmap::new(),
            };
        }

        self.sparse
            .filter_path_bitmap(path, |candidate| scalar_json_eq(candidate, scalar))
    }

    fn rows_with_object_at(&self, prefix: &str) -> RoaringBitmap {
        let mut bm = RoaringBitmap::new();
        let child_prefix = format!("{prefix}.");

        for sub in &self.subcolumns {
            if sub.path.starts_with(&child_prefix) {
                bm = bm.union(sub.presence.bitmap());
                bm = bm.union(&sub.null_mask);
            }
        }
        for meta in &self.sparse.paths {
            if meta.path.starts_with(&child_prefix) {
                bm = bm.union(&meta.present);
            }
        }
        if self.sparse.path_lookup.contains_key(prefix) {
            let empty_objs = self
                .sparse
                .filter_path_bitmap(prefix, |v| matches!(v, JsonScalar::RawJson(r) if r == "{}"));
            bm = bm.union(&empty_objs);
        }
        bm.run_optimize();
        bm
    }
}

/// Tree node used exclusively during canonical JSON document reconstruction.
#[derive(Default)]
enum ObjNode {
    #[default]
    Empty,
    Object(BTreeMap<String, ObjNode>),
    Leaf(JsonScalar),
}

impl ObjNode {
    fn insert(&mut self, segments: &[String], value: JsonScalar) {
        let Some((head, tail)) = segments.split_first() else {
            *self = Self::Leaf(value);
            return;
        };
        if !matches!(self, Self::Object(_)) {
            *self = Self::Object(BTreeMap::new());
        }
        let Self::Object(ref mut map) = self else {
            return;
        };
        if tail.is_empty() {
            map.insert(head.clone(), Self::Leaf(value));
        } else {
            map.entry(head.clone()).or_default().insert(tail, value);
        }
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Empty => out.push_str("{}"),
            Self::Leaf(val) => val.write_json(out),
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

/// Escapes `.` and `\` in an object key segment so dotted paths remain collision-free.
fn append_segment(buf: &mut String, seg: &str, needs_dot: bool) {
    if needs_dot {
        buf.push('.');
    }
    if !seg.bytes().any(|b| b == b'.' || b == b'\\') {
        buf.push_str(seg);
        return;
    }
    for ch in seg.chars() {
        if ch == '.' || ch == '\\' {
            buf.push('\\');
        }
        buf.push(ch);
    }
}

/// Iteratively extracts all leaf `(dotted_path, segments, scalar)` entries from a JSON object,
/// enforcing `max_depth` strictly against hostile nesting.
fn extract_object_leaves<'a, 'doc>(
    root: &ValueRef<'a, 'doc>,
    max_depth: usize,
    out: &mut Vec<(String, Vec<String>, JsonScalar)>,
) -> Result<(), JsonError> {
    struct Frame<'a, 'doc> {
        entries: Vec<(&'doc str, ValueRef<'a, 'doc>)>,
        next: usize,
        path_len: usize,
        segs_len: usize,
        depth: usize,
    }

    let mut path_buf = String::with_capacity(64);
    let mut segs_buf: Vec<String> = Vec::with_capacity(8);
    let mut stack = vec![Frame {
        entries: root.entries().collect(),
        next: 0,
        path_len: 0,
        segs_len: 0,
        depth: 1,
    }];

    while let Some(frame) = stack.last_mut() {
        if frame.next >= frame.entries.len() {
            path_buf.truncate(frame.path_len);
            segs_buf.truncate(frame.segs_len);
            stack.pop();
            continue;
        }
        let (key, val) = frame.entries[frame.next];
        frame.next += 1;
        let saved_path_len = path_buf.len();
        let saved_segs_len = segs_buf.len();
        let next_depth = frame.depth + 1;

        append_segment(&mut path_buf, key, !segs_buf.is_empty());
        segs_buf.push(key.to_owned());

        match val.kind() {
            ValueKind::Object if !val.is_empty() => {
                if next_depth > max_depth {
                    return Err(JsonError::MaxDepthExceeded { max_depth });
                }
                stack.push(Frame {
                    entries: val.entries().collect(),
                    next: 0,
                    path_len: saved_path_len,
                    segs_len: saved_segs_len,
                    depth: next_depth,
                });
            }
            ValueKind::Object => {
                out.push((
                    path_buf.clone(),
                    segs_buf.clone(),
                    JsonScalar::RawJson("{}".to_owned()),
                ));
                path_buf.truncate(saved_path_len);
                segs_buf.truncate(saved_segs_len);
            }
            ValueKind::Array => {
                out.push((
                    path_buf.clone(),
                    segs_buf.clone(),
                    JsonScalar::RawJson(val.to_json(false)),
                ));
                path_buf.truncate(saved_path_len);
                segs_buf.truncate(saved_segs_len);
            }
            ValueKind::Null => {
                out.push((path_buf.clone(), segs_buf.clone(), JsonScalar::Null));
                path_buf.truncate(saved_path_len);
                segs_buf.truncate(saved_segs_len);
            }
            ValueKind::Bool => {
                out.push((
                    path_buf.clone(),
                    segs_buf.clone(),
                    JsonScalar::Bool(val.as_bool().unwrap_or(false)),
                ));
                path_buf.truncate(saved_path_len);
                segs_buf.truncate(saved_segs_len);
            }
            ValueKind::Number => {
                let scalar = match val.as_number() {
                    Some(ParsedNumber::Int(i)) => JsonScalar::Int(i),
                    Some(ParsedNumber::Uint(u)) => match i64::try_from(u) {
                        Ok(i) => JsonScalar::Int(i),
                        Err(_) => JsonScalar::Uint(u),
                    },
                    Some(ParsedNumber::Float(f)) => JsonScalar::Float(f),
                    None => JsonScalar::Float(val.as_f64().unwrap_or(0.0)),
                };
                out.push((path_buf.clone(), segs_buf.clone(), scalar));
                path_buf.truncate(saved_path_len);
                segs_buf.truncate(saved_segs_len);
            }
            ValueKind::String => {
                out.push((
                    path_buf.clone(),
                    segs_buf.clone(),
                    JsonScalar::Text(val.as_str().unwrap_or_default().to_owned()),
                ));
                path_buf.truncate(saved_path_len);
                segs_buf.truncate(saved_segs_len);
            }
        }
    }
    Ok(())
}

/// Recursive JSONB `@>` containment test over parsed `dinkydb_json_tape::ValueRef` trees.
fn value_contains(doc: &ValueRef<'_, '_>, probe: &ValueRef<'_, '_>, depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    match (doc.kind(), probe.kind()) {
        (ValueKind::Null, ValueKind::Null) => true,
        (ValueKind::Bool, ValueKind::Bool) => doc.as_bool() == probe.as_bool(),
        (ValueKind::String, ValueKind::String) => doc.as_str() == probe.as_str(),
        (ValueKind::Number, ValueKind::Number) => doc.structural_eq(probe),
        (ValueKind::Object, ValueKind::Object) => {
            for (k, pv) in probe.entries() {
                match doc.get(k) {
                    Some(dv) if value_contains(&dv, &pv, depth + 1) => {}
                    _ => return false,
                }
            }
            true
        }
        (ValueKind::Array, ValueKind::Array) => {
            for pv in probe.elements() {
                if !doc.elements().any(|dv| value_contains(&dv, &pv, depth + 1)) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

fn scalar_json_eq(a: &JsonScalar, b: &JsonScalar) -> bool {
    match (a, b) {
        (JsonScalar::Null, JsonScalar::Null) => true,
        (JsonScalar::Bool(x), JsonScalar::Bool(y)) => x == y,
        (JsonScalar::Text(x), JsonScalar::Text(y)) => x == y,
        (JsonScalar::Int(x), JsonScalar::Int(y)) => x == y,
        (JsonScalar::Uint(x), JsonScalar::Uint(y)) => x == y,
        (JsonScalar::Int(x), JsonScalar::Uint(y)) => *x >= 0 && (*x as u64) == *y,
        (JsonScalar::Uint(x), JsonScalar::Int(y)) => *y >= 0 && *x == (*y as u64),
        (JsonScalar::Float(x), JsonScalar::Float(y)) => x == y,
        (JsonScalar::Int(x), JsonScalar::Float(y)) | (JsonScalar::Float(y), JsonScalar::Int(x)) => {
            y.is_finite()
                && y.fract() == 0.0
                && *y >= i64::MIN as f64
                && *y < 9223372036854775808.0
                && (*y as i64) == *x
        }
        (JsonScalar::Uint(x), JsonScalar::Float(y))
        | (JsonScalar::Float(y), JsonScalar::Uint(x)) => {
            y.is_finite()
                && *y >= 0.0
                && y.fract() == 0.0
                && *y < 18446744073709551616.0
                && (*y as u64) == *x
        }
        _ => false,
    }
}

/// Linear-time SQL `LIKE` matcher (`%` = 0+ bytes, `_` = 1 byte) used on sparse tail entries.
fn sql_like_bytes(text: &[u8], pattern: &[u8]) -> bool {
    let m = pattern.len();
    let mut curr = vec![false; m + 1];
    let mut next = vec![false; m + 1];
    curr[0] = true;
    for j in 0..m {
        if curr[j] && pattern[j] == b'%' {
            curr[j + 1] = true;
        }
    }
    for &byte in text {
        next.fill(false);
        for (j, &p) in pattern.iter().enumerate() {
            if !curr[j] {
                continue;
            }
            if p == b'%' {
                next[j] = true;
            } else if p == b'_' || p == byte {
                next[j + 1] = true;
            }
        }
        if pattern.last() == Some(&b'%') && curr[m] {
            next[m] = true;
        }
        for j in 0..m {
            if next[j] && pattern[j] == b'%' {
                next[j + 1] = true;
            }
        }
        std::mem::swap(&mut curr, &mut next);
    }
    curr[m]
}

fn bitmap_to_vec(bm: &RoaringBitmap) -> Vec<u32> {
    let mut out = Vec::with_capacity(bm.cardinality() as usize);
    // Iterate serialized containers or scan? RoaringBitmap does not expose an iterator yet,
    // so decode directly from `to_bytes()` in strictly ascending order.
    let bytes = bm.to_bytes();
    if bytes.len() < 4 {
        return out;
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let mut pos = 4usize;
    for _ in 0..count {
        if pos + 3 > bytes.len() {
            break;
        }
        let hi = u32::from(u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap())) << 16;
        let tag = bytes[pos + 2];
        pos += 3;
        match tag {
            0 => {
                if pos + 4 > bytes.len() {
                    break;
                }
                let n = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                for _ in 0..n {
                    if pos + 2 > bytes.len() {
                        break;
                    }
                    let lo = u32::from(u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap()));
                    out.push(hi | lo);
                    pos += 2;
                }
            }
            1 => {
                for wi in 0..1024usize {
                    if pos + 8 > bytes.len() {
                        break;
                    }
                    let mut w = u64::from_le_bytes(bytes[pos..pos + 8].try_into().unwrap());
                    pos += 8;
                    let base = hi | ((wi * 64) as u32);
                    while w != 0 {
                        out.push(base + w.trailing_zeros());
                        w &= w - 1;
                    }
                }
            }
            2 => {
                if pos + 4 > bytes.len() {
                    break;
                }
                let n = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
                pos += 4;
                for _ in 0..n {
                    if pos + 4 > bytes.len() {
                        break;
                    }
                    let s = u32::from(u16::from_le_bytes(bytes[pos..pos + 2].try_into().unwrap()));
                    let e = u32::from(u16::from_le_bytes(
                        bytes[pos + 2..pos + 4].try_into().unwrap(),
                    ));
                    out.extend((hi | s)..=(hi | e));
                    pos += 4;
                }
            }
            _ => break,
        }
    }
    out
}
