//! `#![forbid(unsafe_code)]` spill-safe external merge sort and Grace hash join operators.
//!
//! When an input exceeds `work_mem_bytes`, runs/partitions are streamed to self-cleaning temp
//! files under `std::env::temp_dir()` so peak RAM stays bounded while keeping exact SQL semantics.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use dinkydb_core::{decode_row, encode_row, Value};
use dinkydb_ivm::GroupKey;
use dinkydb_sql::JoinType;

use crate::error::ExecError;

/// Default memory budget per sort or hash-join operator before spilling to temp files (16 MiB).
pub const DEFAULT_WORK_MEM_BYTES: usize = 16 * 1024 * 1024;

static SPILL_SEQ: AtomicU64 = AtomicU64::new(1);

/// Self-deleting temporary spill file removed automatically when dropped.
pub struct TempSpillFile {
    path: PathBuf,
    file: File,
}

impl TempSpillFile {
    pub fn create(label: &str) -> Result<Self, ExecError> {
        let seq = SPILL_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dinkydb_spill_{}_{label}_{seq}.tmp",
            std::process::id()
        ));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| ExecError::Runtime(format!("failed creating spill file: {e}")))?;
        Ok(Self { path, file })
    }

    pub fn writer(&self) -> Result<BufWriter<File>, ExecError> {
        let dup = self
            .file
            .try_clone()
            .map_err(|e| ExecError::Runtime(format!("spill file clone failed: {e}")))?;
        Ok(BufWriter::new(dup))
    }

    pub fn reader_from_start(&mut self) -> Result<BufReader<&mut File>, ExecError> {
        use std::io::{Seek, SeekFrom};
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| ExecError::Runtime(format!("spill file seek failed: {e}")))?;
        Ok(BufReader::new(&mut self.file))
    }
}

impl Drop for TempSpillFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Estimates heap memory bytes occupied by a row slice for spill-threshold accounting.
pub fn estimate_row_bytes(row: &[Value]) -> usize {
    let mut bytes = row.len().saturating_mul(std::mem::size_of::<Value>());
    for v in row {
        match v {
            Value::Text(s) => bytes = bytes.saturating_add(s.len()),
            Value::Blob(b) => bytes = bytes.saturating_add(b.len()),
            _ => {}
        }
    }
    bytes
}

fn write_framed_entry(
    w: &mut BufWriter<File>,
    keys: &[Value],
    row: &[Value],
) -> Result<(), ExecError> {
    let kb = encode_row(keys);
    let rb = encode_row(row);
    let klen = u32::try_from(kb.len())
        .map_err(|_| ExecError::Runtime("spill key exceeds 4 GiB".into()))?;
    let rlen = u32::try_from(rb.len())
        .map_err(|_| ExecError::Runtime("spill row exceeds 4 GiB".into()))?;
    w.write_all(&klen.to_le_bytes())
        .and_then(|()| w.write_all(&rlen.to_le_bytes()))
        .and_then(|()| w.write_all(&kb))
        .and_then(|()| w.write_all(&rb))
        .map_err(|e| ExecError::Runtime(format!("spill write failed: {e}")))
}

type FramedEntry = (Vec<Value>, Vec<Value>);

fn read_framed_entry(r: &mut impl Read) -> Result<Option<FramedEntry>, ExecError> {
    let mut hdr = [0u8; 8];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ExecError::Runtime(format!("spill read failed: {e}"))),
    }
    let klen = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let rlen = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let mut kb = vec![0u8; klen];
    let mut rb = vec![0u8; rlen];
    r.read_exact(&mut kb)
        .and_then(|()| r.read_exact(&mut rb))
        .map_err(|e| ExecError::Runtime(format!("spill payload read failed: {e}")))?;
    Ok(Some((decode_row(&kb)?, decode_row(&rb)?)))
}

struct HeapItem<'a, F> {
    run_idx: usize,
    seq: u64,
    keys: Vec<Value>,
    row: Vec<Value>,
    cmp: &'a F,
}

impl<F: Fn(&[Value], &[Value]) -> Ordering> PartialEq for HeapItem<'_, F> {
    fn eq(&self, other: &Self) -> bool {
        (self.cmp)(&self.keys, &other.keys) == Ordering::Equal
            && self.run_idx == other.run_idx
            && self.seq == other.seq
    }
}

impl<F: Fn(&[Value], &[Value]) -> Ordering> Eq for HeapItem<'_, F> {}

impl<F: Fn(&[Value], &[Value]) -> Ordering> PartialOrd for HeapItem<'_, F> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<F: Fn(&[Value], &[Value]) -> Ordering> Ord for HeapItem<'_, F> {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse order because `BinaryHeap` is a max-heap.
        let ord = (self.cmp)(&other.keys, &self.keys);
        if ord != Ordering::Equal {
            ord
        } else {
            other
                .run_idx
                .cmp(&self.run_idx)
                .then_with(|| other.seq.cmp(&self.seq))
        }
    }
}

/// Externally sorts `(rows, keys)` into memory-bounded sorted temp runs and K-way merges them.
/// Returns `(sorted_rows, run_count)`.
pub fn external_merge_sort<F>(
    rows: Vec<Vec<Value>>,
    keys: Vec<Vec<Value>>,
    work_mem_bytes: usize,
    cmp: F,
) -> Result<(Vec<Vec<Value>>, usize), ExecError>
where
    F: Fn(&[Value], &[Value]) -> Ordering,
{
    let budget = work_mem_bytes.max(1024);
    let mut runs: Vec<TempSpillFile> = Vec::new();
    let mut cur_run: Vec<(Vec<Value>, Vec<Value>)> = Vec::new();
    let mut cur_bytes = 0usize;

    let flush_run = |buf: &mut Vec<(Vec<Value>, Vec<Value>)>,
                     runs: &mut Vec<TempSpillFile>|
     -> Result<(), ExecError> {
        if buf.is_empty() {
            return Ok(());
        }
        buf.sort_by(|(ka, _), (kb, _)| cmp(ka, kb));
        let tmp = TempSpillFile::create("sort")?;
        {
            let mut w = tmp.writer()?;
            for (k, r) in buf.drain(..) {
                write_framed_entry(&mut w, &k, &r)?;
            }
            w.flush()
                .map_err(|e| ExecError::Runtime(format!("spill flush failed: {e}")))?;
        }
        runs.push(tmp);
        Ok(())
    };

    // 1. Spill sorted runs bounded by `work_mem_bytes`.
    for (row, key) in rows.into_iter().zip(keys) {
        let entry_bytes = estimate_row_bytes(&row)
            .saturating_add(estimate_row_bytes(&key))
            .max(16);
        if !cur_run.is_empty() && cur_bytes.saturating_add(entry_bytes) > budget {
            flush_run(&mut cur_run, &mut runs)?;
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(entry_bytes);
        cur_run.push((key, row));
    }
    flush_run(&mut cur_run, &mut runs)?;

    let run_count = runs.len();
    if run_count == 0 {
        return Ok((Vec::new(), 0));
    }

    // 2. Multi-pass K-way merge bounding simultaneously open run FDs to `MAX_MERGE_FANIN` (32)
    //    so multi-GiB sorts never exhaust `RLIMIT_NOFILE`.
    const MAX_MERGE_FANIN: usize = 32;
    while runs.len() > MAX_MERGE_FANIN {
        let mut next_runs: Vec<TempSpillFile> =
            Vec::with_capacity(runs.len().div_ceil(MAX_MERGE_FANIN));
        let mut iter = runs.into_iter();
        loop {
            let mut chunk: Vec<TempSpillFile> = iter.by_ref().take(MAX_MERGE_FANIN).collect();
            if chunk.is_empty() {
                break;
            }
            if chunk.len() == 1 {
                next_runs.push(chunk.pop().unwrap());
                continue;
            }
            let merged_tmp = TempSpillFile::create("sort_merge")?;
            {
                let mut w = merged_tmp.writer()?;
                let mut readers: Vec<BufReader<&mut File>> = Vec::with_capacity(chunk.len());
                for tmp in &mut chunk {
                    readers.push(tmp.reader_from_start()?);
                }
                let mut heap: BinaryHeap<HeapItem<'_, F>> =
                    BinaryHeap::with_capacity(readers.len());
                let mut seq = 0u64;
                for (run_idx, reader) in readers.iter_mut().enumerate() {
                    if let Some((k, r)) = read_framed_entry(reader)? {
                        heap.push(HeapItem {
                            run_idx,
                            seq,
                            keys: k,
                            row: r,
                            cmp: &cmp,
                        });
                        seq += 1;
                    }
                }
                while let Some(item) = heap.pop() {
                    let ridx = item.run_idx;
                    write_framed_entry(&mut w, &item.keys, &item.row)?;
                    if let Some((k, r)) = read_framed_entry(&mut readers[ridx])? {
                        heap.push(HeapItem {
                            run_idx: ridx,
                            seq,
                            keys: k,
                            row: r,
                            cmp: &cmp,
                        });
                        seq += 1;
                    }
                }
                w.flush()
                    .map_err(|e| ExecError::Runtime(format!("spill merge flush failed: {e}")))?;
            }
            next_runs.push(merged_tmp);
        }
        runs = next_runs;
    }

    // 3. Final K-way merge (at most `MAX_MERGE_FANIN` open FDs).
    let mut readers: Vec<BufReader<&mut File>> = Vec::with_capacity(runs.len());
    for tmp in &mut runs {
        readers.push(tmp.reader_from_start()?);
    }

    let mut heap: BinaryHeap<HeapItem<'_, F>> = BinaryHeap::with_capacity(readers.len());
    let mut seq = 0u64;
    for (run_idx, reader) in readers.iter_mut().enumerate() {
        if let Some((k, r)) = read_framed_entry(reader)? {
            heap.push(HeapItem {
                run_idx,
                seq,
                keys: k,
                row: r,
                cmp: &cmp,
            });
            seq += 1;
        }
    }

    let mut out = Vec::new();
    while let Some(item) = heap.pop() {
        let ridx = item.run_idx;
        out.push(item.row);
        if let Some((k, r)) = read_framed_entry(&mut readers[ridx])? {
            heap.push(HeapItem {
                run_idx: ridx,
                seq,
                keys: k,
                row: r,
                cmp: &cmp,
            });
            seq += 1;
        }
    }

    Ok((out, run_count))
}

/// Spill-safe Grace hash join partitioning build & probe inputs via BLAKE3 across temp files.
/// Returns `(joined_rows, partition_count)`.
#[allow(clippy::too_many_arguments)]
pub fn grace_hash_join<F>(
    build_items: Vec<(Vec<Value>, Vec<Value>)>,
    probe_items: Vec<(Option<Vec<Value>>, Vec<Value>)>,
    build_null_rows: Vec<Vec<Value>>,
    build_cols: usize,
    probe_cols: usize,
    join_type: JoinType,
    build_is_left: bool,
    work_mem_bytes: usize,
    mut residual_check: F,
) -> Result<(Vec<Vec<Value>>, usize), ExecError>
where
    F: FnMut(&[Value]) -> Result<bool, ExecError>,
{
    let budget = work_mem_bytes.max(1024);
    let build_bytes: usize = build_items
        .iter()
        .map(|(k, r)| estimate_row_bytes(k).saturating_add(estimate_row_bytes(r)))
        .sum();
    let num_parts = ((build_bytes / budget).max(2) * 2).clamp(4, 64);

    let mut build_files = Vec::with_capacity(num_parts);
    let mut probe_files = Vec::with_capacity(num_parts);
    let mut build_writers = Vec::with_capacity(num_parts);
    let mut probe_writers = Vec::with_capacity(num_parts);
    for p in 0..num_parts {
        let bf = TempSpillFile::create(&format!("hb_{p}"))?;
        let pf = TempSpillFile::create(&format!("hp_{p}"))?;
        build_writers.push(bf.writer()?);
        probe_writers.push(pf.writer()?);
        build_files.push(bf);
        probe_files.push(pf);
    }

    // Fast non-cryptographic SIMD hash partitioning (avoids cryptographic BLAKE3 + per-row Vec alloc).
    let hash_part = |keys: &[Value]| -> usize {
        use std::hash::Hasher;
        let mut h = dinkydb_math::SimdStdHasher::default();
        for v in keys {
            dinkydb_ivm::OrderedValue::hash_value(v, &mut h);
        }
        (h.finish() as usize) % num_parts
    };

    // 1. Partition build side across BLAKE3-hashed spill files.
    for (k, row) in build_items {
        let p = hash_part(&k);
        write_framed_entry(&mut build_writers[p], &k, &row)?;
    }

    // 2. Partition probe side (emitting unmatched NULL-key probe rows for outer joins).
    let emit_unmatched_probe =
        matches!(join_type, JoinType::Left | JoinType::Right | JoinType::Full);
    let mut out_rows = Vec::new();
    let build_nulls = vec![Value::Null; build_cols];
    for (k_opt, row) in probe_items {
        if let Some(k) = k_opt {
            let p = hash_part(&k);
            write_framed_entry(&mut probe_writers[p], &k, &row)?;
        } else if emit_unmatched_probe {
            out_rows.push(assemble_row(build_is_left, &build_nulls, &row));
        }
    }

    for mut w in build_writers {
        w.flush()
            .map_err(|e| ExecError::Runtime(format!("spill build flush failed: {e}")))?;
    }
    for mut w in probe_writers {
        w.flush()
            .map_err(|e| ExecError::Runtime(format!("spill probe flush failed: {e}")))?;
    }

    // 3. Join each partition independently inside bounded memory.
    for p in 0..num_parts {
        let mut b_rows: Vec<Vec<Value>> = Vec::new();
        let mut ht: HashMap<GroupKey, Vec<usize>, dinkydb_math::SimdBuildHasher> =
            HashMap::with_hasher(dinkydb_math::SimdBuildHasher);
        {
            let mut br = build_files[p].reader_from_start()?;
            while let Some((k, row)) = read_framed_entry(&mut br)? {
                let idx = b_rows.len();
                b_rows.push(row);
                ht.entry(GroupKey::from_values(&k)).or_default().push(idx);
            }
        }
        let mut matched_build = if join_type == JoinType::Full {
            vec![false; b_rows.len()]
        } else {
            Vec::new()
        };
        {
            let mut pr = probe_files[p].reader_from_start()?;
            while let Some((k, p_row)) = read_framed_entry(&mut pr)? {
                let gk = GroupKey::from_values(&k);
                let mut matched_any = false;
                if let Some(b_idxs) = ht.get(&gk) {
                    for &b_idx in b_idxs {
                        let combined = assemble_row(build_is_left, &b_rows[b_idx], &p_row);
                        if !residual_check(&combined)? {
                            continue;
                        }
                        if join_type == JoinType::Full {
                            matched_build[b_idx] = true;
                        }
                        out_rows.push(combined);
                        matched_any = true;
                    }
                }
                if !matched_any && emit_unmatched_probe {
                    out_rows.push(assemble_row(build_is_left, &build_nulls, &p_row));
                }
            }
        }
        if join_type == JoinType::Full {
            let probe_nulls = vec![Value::Null; probe_cols];
            for (b_idx, b_row) in b_rows.iter().enumerate() {
                if !matched_build[b_idx] {
                    out_rows.push(assemble_row(build_is_left, b_row, &probe_nulls));
                }
            }
        }
    }

    if join_type == JoinType::Full {
        let probe_nulls = vec![Value::Null; probe_cols];
        for b_row in build_null_rows {
            out_rows.push(assemble_row(build_is_left, &b_row, &probe_nulls));
        }
    }

    Ok((out_rows, num_parts))
}

#[inline]
fn assemble_row(build_is_left: bool, build_row: &[Value], probe_row: &[Value]) -> Vec<Value> {
    let mut out = Vec::with_capacity(build_row.len() + probe_row.len());
    if build_is_left {
        out.extend(build_row.iter().cloned());
        out.extend(probe_row.iter().cloned());
    } else {
        out.extend(probe_row.iter().cloned());
        out.extend(build_row.iter().cloned());
    }
    out
}
