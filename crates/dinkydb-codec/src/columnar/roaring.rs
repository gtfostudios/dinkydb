//! Compact `#![forbid(unsafe_code)]` Roaring Bitmap (`u32`) with automatic `Array` / `Bitmap` / `Run`
//! containers for selection vectors, inverted posting lists, and NULL/visibility masks.
//!
//! Uses SoA `(keys: Vec<u16>, containers: Vec<Container>)` storage, runtime-dispatched hardware
//! `POPCNT` / `NEON vcnt` (`sqwsh-hw`), fused 1024-word SIMD `AND`/`OR` + popcnt, and zero-bitmap
//! `Array ∩ Array` / `Array ∩ Bitmap` / `Run ∩ Run` intersections.

use crate::columnar::ColumnarError;

const ARRAY_MAX_LEN: usize = 4096;
const BITMAP_WORDS: usize = 1024; // 65,536 bits = 8 KiB

#[derive(Debug, Clone, PartialEq, Eq)]
enum Container {
    Array(Vec<u16>),
    Bitmap(Box<[u64; BITMAP_WORDS]>),
    /// Inclusive intervals `[start, end]` sorted and disjoint.
    Runs(Vec<(u16, u16)>),
}

impl Container {
    #[inline]
    fn cardinality(&self) -> u32 {
        match self {
            Self::Array(v) => v.len() as u32,
            Self::Bitmap(b) => dinkydb_hw::popcnt_u64_slice(&b[..]),
            Self::Runs(r) => r
                .iter()
                .map(|&(s, e)| u32::from(e) - u32::from(s) + 1)
                .sum(),
        }
    }

    #[inline]
    fn contains(&self, low: u16) -> bool {
        match self {
            Self::Array(v) => dinkydb_hw::search_u16_sorted(v, low).is_ok(),
            Self::Bitmap(b) => (b[usize::from(low) / 64] & (1u64 << (low % 64))) != 0,
            Self::Runs(r) => {
                let pos = r.partition_point(|&(s, _)| s <= low);
                pos > 0 && low <= r[pos - 1].1
            }
        }
    }

    fn insert(&mut self, low: u16) -> bool {
        match self {
            Self::Array(v) => match dinkydb_hw::search_u16_sorted(v, low) {
                Ok(_) => false,
                Err(pos) => {
                    v.insert(pos, low);
                    if v.len() > ARRAY_MAX_LEN {
                        let mut bm = Box::new([0u64; BITMAP_WORDS]);
                        for &x in v.iter() {
                            bm[usize::from(x) / 64] |= 1u64 << (x % 64);
                        }
                        *self = Self::Bitmap(bm);
                    }
                    true
                }
            },
            Self::Bitmap(b) => {
                let wi = usize::from(low) / 64;
                let mask = 1u64 << (low % 64);
                let prev = (b[wi] & mask) != 0;
                b[wi] |= mask;
                !prev
            }
            Self::Runs(r) => {
                let pos = r.partition_point(|&(s, _)| s <= low);
                if pos > 0 && low <= r[pos - 1].1 {
                    return false;
                }
                let mut bm = runs_to_bitmap(r);
                let wi = usize::from(low) / 64;
                let mask = 1u64 << (low % 64);
                bm[wi] |= mask;
                *self = Self::Bitmap(bm);
                true
            }
        }
    }

    /// Converts container to its tightest representation without unnecessary 8 KiB allocations.
    fn optimize(&mut self) {
        match self {
            Self::Array(v) => {
                if v.is_empty() {
                    return;
                }
                // Count runs directly on sorted `u16` slice (zero 8 KiB bitmap allocation).
                let mut run_count = 1usize;
                for w in v.windows(2) {
                    if w[1] != w[0].wrapping_add(1) {
                        run_count += 1;
                    }
                }
                if run_count * 4 <= v.len() * 2 {
                    let mut runs = Vec::with_capacity(run_count);
                    let mut start = v[0];
                    let mut end = v[0];
                    for &x in &v[1..] {
                        if x == end.wrapping_add(1) {
                            end = x;
                        } else {
                            runs.push((start, end));
                            start = x;
                            end = x;
                        }
                    }
                    runs.push((start, end));
                    *self = Self::Runs(runs);
                }
            }
            Self::Runs(r) => {
                if r.is_empty() {
                    *self = Self::Array(Vec::new());
                    return;
                }
                let card: usize = r
                    .iter()
                    .map(|&(s, e)| usize::from(e) - usize::from(s) + 1)
                    .sum();
                let run_bytes = r.len() * 4;
                let array_bytes = card * 2;
                let bitmap_bytes = BITMAP_WORDS * 8;
                if run_bytes <= array_bytes && run_bytes < bitmap_bytes {
                    return;
                }
                if card <= ARRAY_MAX_LEN {
                    let mut arr = Vec::with_capacity(card);
                    for &(s, e) in r.iter() {
                        arr.extend(s..=e);
                    }
                    *self = Self::Array(arr);
                } else {
                    let bm = runs_to_bitmap(r);
                    *self = Self::Bitmap(bm);
                }
            }
            Self::Bitmap(bm) => {
                let card = dinkydb_hw::popcnt_u64_slice(&bm[..]) as usize;
                if card == 0 {
                    *self = Self::Array(Vec::new());
                    return;
                }
                // SWAR O(1)-per-word run count before materializing any `Runs` Vec.
                let run_count = count_bitmap_runs(bm);
                let run_bytes = run_count * 4;
                let array_bytes = card * 2;
                let bitmap_bytes = BITMAP_WORDS * 8;

                if run_bytes <= array_bytes && run_bytes < bitmap_bytes {
                    *self = Self::Runs(bitmap_to_runs(bm, run_count));
                } else if card <= ARRAY_MAX_LEN {
                    *self = Self::Array(bitmap_to_array(bm, card));
                }
            }
        }
    }

    fn size_bytes(&self) -> usize {
        match self {
            Self::Array(v) => v.len() * 2 + 8,
            Self::Bitmap(_) => BITMAP_WORDS * 8 + 8,
            Self::Runs(r) => r.len() * 4 + 8,
        }
    }
}

/// Counts exact contiguous 1-bit runs in a 1024-word bitmap in `O(1)` SWAR ops per word.
#[inline]
fn count_bitmap_runs(bm: &[u64; BITMAP_WORDS]) -> usize {
    let mut runs = 0usize;
    let mut prev_msb = 0u64;
    for &w in bm.iter() {
        // Rising edges inside `w`: bits set in `w` whose right neighbor is 0.
        let starts = w & !(w << 1);
        let mut word_runs = starts.count_ones() as usize;
        // If bit 0 is set and the previous word ended with bit 63 set, it continues that run.
        word_runs -= (w & prev_msb & 1) as usize;
        runs += word_runs;
        prev_msb = w >> 63;
    }
    runs
}

/// Extracts all contiguous 1-bit intervals from `bm` using `trailing_zeros`/`trailing_ones` jumps.
fn bitmap_to_runs(bm: &[u64; BITMAP_WORDS], cap: usize) -> Vec<(u16, u16)> {
    let mut runs = Vec::with_capacity(cap);
    let mut in_run = false;
    let mut start = 0u16;
    for (wi, &w) in bm.iter().enumerate() {
        let base = wi * 64;
        if w == 0 {
            if in_run {
                runs.push((start, (base - 1) as u16));
                in_run = false;
            }
            continue;
        }
        if w == u64::MAX {
            if !in_run {
                start = base as u16;
                in_run = true;
            }
            continue;
        }
        let mut bit = 0u32;
        while bit < 64 {
            let shifted = w >> bit;
            if in_run {
                let ones = shifted.trailing_ones();
                bit += ones;
                if bit < 64 {
                    runs.push((start, (base + bit as usize - 1) as u16));
                    in_run = false;
                }
            } else {
                if shifted == 0 {
                    break;
                }
                let zeros = shifted.trailing_zeros();
                bit += zeros;
                if bit < 64 {
                    start = (base + bit as usize) as u16;
                    in_run = true;
                }
            }
        }
    }
    if in_run {
        runs.push((start, u16::MAX));
    }
    runs
}

fn bitmap_to_array(bm: &[u64; BITMAP_WORDS], cap: usize) -> Vec<u16> {
    let mut arr = Vec::with_capacity(cap);
    for (wi, &w) in bm.iter().enumerate() {
        let base = wi * 64;
        let mut rem = w;
        while rem != 0 {
            let tz = rem.trailing_zeros() as usize;
            arr.push((base + tz) as u16);
            rem &= rem - 1;
        }
    }
    arr
}

/// Word-level range fill into a 64-bit bitmap slice (sets inclusive `[s, e]` in O((e-s)/64)).
#[inline]
fn set_range_in_words(words: &mut [u64], s: usize, e: usize) {
    let w_start = s / 64;
    let w_end = e / 64;
    let lo_mask = u64::MAX << (s % 64);
    let hi_shift = 63 - (e % 64);
    let hi_mask = u64::MAX >> hi_shift;
    if w_start == w_end {
        words[w_start] |= lo_mask & hi_mask;
    } else {
        words[w_start] |= lo_mask;
        for w in &mut words[w_start + 1..w_end] {
            *w = u64::MAX;
        }
        words[w_end] |= hi_mask;
    }
}

fn runs_to_bitmap(runs: &[(u16, u16)]) -> Box<[u64; BITMAP_WORDS]> {
    let mut bm = Box::new([0u64; BITMAP_WORDS]);
    for &(s, e) in runs {
        set_range_in_words(&mut bm[..], usize::from(s), usize::from(e));
    }
    bm
}

fn intersect_containers(ca: &Container, cb: &Container) -> Option<Container> {
    match (ca, cb) {
        (Container::Array(a), Container::Array(b)) => {
            let mut out = Vec::with_capacity(a.len().min(b.len()));
            dinkydb_hw::intersect_sorted_u16(a, b, &mut out);
            if out.is_empty() {
                None
            } else {
                Some(Container::Array(out))
            }
        }
        (Container::Array(arr), Container::Bitmap(bm))
        | (Container::Bitmap(bm), Container::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for &x in arr {
                if (bm[usize::from(x) / 64] & (1u64 << (x % 64))) != 0 {
                    out.push(x);
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(Container::Array(out))
            }
        }
        (Container::Array(arr), Container::Runs(runs))
        | (Container::Runs(runs), Container::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            let mut ri = 0usize;
            for &x in arr {
                while ri < runs.len() && runs[ri].1 < x {
                    ri += 1;
                }
                if ri >= runs.len() {
                    break;
                }
                if x >= runs[ri].0 {
                    out.push(x);
                }
            }
            if out.is_empty() {
                None
            } else {
                Some(Container::Array(out))
            }
        }
        (Container::Runs(ra), Container::Runs(rb)) => {
            let mut out = Vec::new();
            let mut i = 0usize;
            let mut j = 0usize;
            while i < ra.len() && j < rb.len() {
                let lo = ra[i].0.max(rb[j].0);
                let hi = ra[i].1.min(rb[j].1);
                if lo <= hi {
                    out.push((lo, hi));
                }
                if ra[i].1 < rb[j].1 {
                    i += 1;
                } else {
                    j += 1;
                }
            }
            if out.is_empty() {
                None
            } else {
                let mut c = Container::Runs(out);
                c.optimize();
                Some(c)
            }
        }
        (Container::Bitmap(ba), Container::Bitmap(bb)) => {
            let mut res = Box::new([0u64; BITMAP_WORDS]);
            let pop = dinkydb_hw::bitmap_and_u64_1024(ba, bb, &mut res) as usize;
            if pop == 0 {
                None
            } else if pop <= ARRAY_MAX_LEN {
                Some(Container::Array(bitmap_to_array(&res, pop)))
            } else {
                Some(Container::Bitmap(res))
            }
        }
        (Container::Bitmap(bm), Container::Runs(runs))
        | (Container::Runs(runs), Container::Bitmap(bm)) => {
            let mut res = runs_to_bitmap(runs);
            let pop = dinkydb_hw::bitmap_and_inplace_u64_1024(&mut res, bm) as usize;
            if pop == 0 {
                None
            } else {
                let mut c = Container::Bitmap(res);
                c.optimize();
                Some(c)
            }
        }
    }
}

fn union_containers(ca: &Container, cb: &Container) -> Container {
    match (ca, cb) {
        (Container::Bitmap(ba), Container::Bitmap(bb)) => {
            let mut res = Box::new([0u64; BITMAP_WORDS]);
            let _ = dinkydb_hw::bitmap_or_u64_1024(ba, bb, &mut res);
            let mut c = Container::Bitmap(res);
            c.optimize();
            c
        }
        (Container::Bitmap(bm), Container::Array(arr))
        | (Container::Array(arr), Container::Bitmap(bm)) => {
            let mut res = bm.clone();
            for &x in arr {
                res[usize::from(x) / 64] |= 1u64 << (x % 64);
            }
            let mut c = Container::Bitmap(res);
            c.optimize();
            c
        }
        (Container::Bitmap(bm), Container::Runs(runs))
        | (Container::Runs(runs), Container::Bitmap(bm)) => {
            let mut res = bm.clone();
            for &(s, e) in runs {
                set_range_in_words(&mut res[..], usize::from(s), usize::from(e));
            }
            let mut c = Container::Bitmap(res);
            c.optimize();
            c
        }
        (Container::Array(a), Container::Array(b)) => {
            if a.len() + b.len() <= ARRAY_MAX_LEN {
                let mut out = Vec::with_capacity(a.len() + b.len());
                let (mut i, mut j) = (0usize, 0usize);
                while i < a.len() && j < b.len() {
                    if a[i] < b[j] {
                        out.push(a[i]);
                        i += 1;
                    } else if b[j] < a[i] {
                        out.push(b[j]);
                        j += 1;
                    } else {
                        out.push(a[i]);
                        i += 1;
                        j += 1;
                    }
                }
                out.extend_from_slice(&a[i..]);
                out.extend_from_slice(&b[j..]);
                let mut c = Container::Array(out);
                c.optimize();
                return c;
            }
            let mut bm = Box::new([0u64; BITMAP_WORDS]);
            for &x in a {
                bm[usize::from(x) / 64] |= 1u64 << (x % 64);
            }
            for &x in b {
                bm[usize::from(x) / 64] |= 1u64 << (x % 64);
            }
            let mut c = Container::Bitmap(bm);
            c.optimize();
            c
        }
        (Container::Runs(runs), Container::Array(arr))
        | (Container::Array(arr), Container::Runs(runs)) => {
            let mut bm = runs_to_bitmap(runs);
            for &x in arr {
                bm[usize::from(x) / 64] |= 1u64 << (x % 64);
            }
            let mut c = Container::Bitmap(bm);
            c.optimize();
            c
        }
        (Container::Runs(ra), Container::Runs(rb)) => {
            let mut bm = runs_to_bitmap(ra);
            for &(s, e) in rb {
                set_range_in_words(&mut bm[..], usize::from(s), usize::from(e));
            }
            let mut c = Container::Bitmap(bm);
            c.optimize();
            c
        }
    }
}

/// Compact `u32` Roaring Bitmap partitioned by upper 16-bit chunk keys using SoA flat storage.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoaringBitmap {
    keys: Vec<u16>,
    containers: Vec<Container>,
}

impl RoaringBitmap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, value: u32) -> bool {
        let hi = (value >> 16) as u16;
        let lo = (value & 0xFFFF) as u16;
        match dinkydb_hw::search_u16_sorted(&self.keys, hi) {
            Ok(pos) => self.containers[pos].insert(lo),
            Err(pos) => {
                self.keys.insert(pos, hi);
                self.containers.insert(pos, Container::Array(vec![lo]));
                true
            }
        }
    }

    #[inline]
    pub fn contains(&self, value: u32) -> bool {
        let hi = (value >> 16) as u16;
        let lo = (value & 0xFFFF) as u16;
        dinkydb_hw::search_u16_sorted(&self.keys, hi)
            .ok()
            .is_some_and(|pos| self.containers[pos].contains(lo))
    }

    pub fn cardinality(&self) -> u64 {
        self.containers
            .iter()
            .map(|c| u64::from(c.cardinality()))
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.cardinality() == 0
    }

    /// Converts each container to its tightest representation (`Runs`, `Array`, or `Bitmap`).
    pub fn run_optimize(&mut self) {
        let mut write = 0usize;
        for read in 0..self.containers.len() {
            self.containers[read].optimize();
            if self.containers[read].cardinality() > 0 {
                if write != read {
                    self.keys[write] = self.keys[read];
                    self.containers.swap(write, read);
                }
                write += 1;
            }
        }
        self.keys.truncate(write);
        self.containers.truncate(write);
    }

    /// Computes bitmap intersection (`self AND other`) via linear key merge and specialized
    /// container-pair SIMD kernels (zero redundant 8 KiB allocations).
    pub fn intersect(&self, other: &Self) -> Self {
        let mut keys = Vec::with_capacity(self.keys.len().min(other.keys.len()));
        let mut containers = Vec::with_capacity(keys.capacity());
        let (mut i, mut j) = (0usize, 0usize);
        while i < self.keys.len() && j < other.keys.len() {
            let ka = self.keys[i];
            let kb = other.keys[j];
            if ka == kb {
                if let Some(c) = intersect_containers(&self.containers[i], &other.containers[j]) {
                    keys.push(ka);
                    containers.push(c);
                }
                i += 1;
                j += 1;
            } else if ka < kb {
                i += 1;
            } else {
                j += 1;
            }
        }
        Self { keys, containers }
    }

    /// Computes bitmap union (`self OR other`) via linear key merge and fused SIMD kernels.
    pub fn union(&self, other: &Self) -> Self {
        let mut keys = Vec::with_capacity(self.keys.len().max(other.keys.len()));
        let mut containers = Vec::with_capacity(keys.capacity());
        let (mut i, mut j) = (0usize, 0usize);
        while i < self.keys.len() && j < other.keys.len() {
            let ka = self.keys[i];
            let kb = other.keys[j];
            if ka == kb {
                keys.push(ka);
                containers.push(union_containers(&self.containers[i], &other.containers[j]));
                i += 1;
                j += 1;
            } else if ka < kb {
                keys.push(ka);
                containers.push(self.containers[i].clone());
                i += 1;
            } else {
                keys.push(kb);
                containers.push(other.containers[j].clone());
                j += 1;
            }
        }
        while i < self.keys.len() {
            keys.push(self.keys[i]);
            containers.push(self.containers[i].clone());
            i += 1;
        }
        while j < other.keys.len() {
            keys.push(other.keys[j]);
            containers.push(other.containers[j].clone());
            j += 1;
        }
        Self { keys, containers }
    }

    /// Serializes to compact little-endian binary format.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(self.containers.len() as u32).to_le_bytes());
        for (&hi, c) in self.keys.iter().zip(self.containers.iter()) {
            out.extend_from_slice(&hi.to_le_bytes());
            match c {
                Container::Array(v) => {
                    out.push(0);
                    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
                    for &x in v {
                        out.extend_from_slice(&x.to_le_bytes());
                    }
                }
                Container::Bitmap(b) => {
                    out.push(1);
                    for &w in b.iter() {
                        out.extend_from_slice(&w.to_le_bytes());
                    }
                }
                Container::Runs(r) => {
                    out.push(2);
                    out.extend_from_slice(&(r.len() as u32).to_le_bytes());
                    for &(s, e) in r {
                        out.extend_from_slice(&s.to_le_bytes());
                        out.extend_from_slice(&e.to_le_bytes());
                    }
                }
            }
        }
        out
    }

    /// Deserializes from bytes created by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ColumnarError> {
        if bytes.len() < 4 {
            return Err(ColumnarError::MalformedBlock);
        }
        let count = u32::from_le_bytes(
            bytes[0..4]
                .try_into()
                .map_err(|_| ColumnarError::MalformedBlock)?,
        ) as usize;
        let mut pos = 4usize;
        let mut keys = Vec::with_capacity(count.min(65536));
        let mut containers = Vec::with_capacity(count.min(65536));
        for _ in 0..count {
            if pos + 3 > bytes.len() {
                return Err(ColumnarError::MalformedBlock);
            }
            let hi = u16::from_le_bytes(
                bytes[pos..pos + 2]
                    .try_into()
                    .map_err(|_| ColumnarError::MalformedBlock)?,
            );
            let tag = bytes[pos + 2];
            pos += 3;
            let container = match tag {
                0 => {
                    if pos + 4 > bytes.len() {
                        return Err(ColumnarError::MalformedBlock);
                    }
                    let n = u32::from_le_bytes(
                        bytes[pos..pos + 4]
                            .try_into()
                            .map_err(|_| ColumnarError::MalformedBlock)?,
                    ) as usize;
                    pos += 4;
                    if n > 65536 || pos + n * 2 > bytes.len() {
                        return Err(ColumnarError::MalformedBlock);
                    }
                    let mut v = Vec::with_capacity(n);
                    for _ in 0..n {
                        v.push(u16::from_le_bytes(
                            bytes[pos..pos + 2]
                                .try_into()
                                .map_err(|_| ColumnarError::MalformedBlock)?,
                        ));
                        pos += 2;
                    }
                    Container::Array(v)
                }
                1 => {
                    if pos + BITMAP_WORDS * 8 > bytes.len() {
                        return Err(ColumnarError::MalformedBlock);
                    }
                    let mut bm = Box::new([0u64; BITMAP_WORDS]);
                    for w in bm.iter_mut() {
                        *w = u64::from_le_bytes(
                            bytes[pos..pos + 8]
                                .try_into()
                                .map_err(|_| ColumnarError::MalformedBlock)?,
                        );
                        pos += 8;
                    }
                    Container::Bitmap(bm)
                }
                2 => {
                    if pos + 4 > bytes.len() {
                        return Err(ColumnarError::MalformedBlock);
                    }
                    let n = u32::from_le_bytes(
                        bytes[pos..pos + 4]
                            .try_into()
                            .map_err(|_| ColumnarError::MalformedBlock)?,
                    ) as usize;
                    pos += 4;
                    if n > 32768 || pos + n * 4 > bytes.len() {
                        return Err(ColumnarError::MalformedBlock);
                    }
                    let mut r = Vec::with_capacity(n);
                    for _ in 0..n {
                        let s = u16::from_le_bytes(
                            bytes[pos..pos + 2]
                                .try_into()
                                .map_err(|_| ColumnarError::MalformedBlock)?,
                        );
                        let e = u16::from_le_bytes(
                            bytes[pos + 2..pos + 4]
                                .try_into()
                                .map_err(|_| ColumnarError::MalformedBlock)?,
                        );
                        pos += 4;
                        r.push((s, e));
                    }
                    Container::Runs(r)
                }
                _ => return Err(ColumnarError::MalformedBlock),
            };
            match keys.binary_search(&hi) {
                Ok(idx) => containers[idx] = container,
                Err(idx) => {
                    keys.insert(idx, hi);
                    containers.insert(idx, container);
                }
            }
        }
        Ok(Self { keys, containers })
    }

    pub fn size_bytes(&self) -> usize {
        self.keys.len() * 2
            + self
                .containers
                .iter()
                .map(Container::size_bytes)
                .sum::<usize>()
    }
}

const PRESENCE_BLOCK_ROWS: usize = 1024;
const PRESENCE_BLOCK_WORDS: usize = PRESENCE_BLOCK_ROWS / 64; // 16 words

/// Compact presence mask pairing a run-optimized [`RoaringBitmap`] with an `O(1)` rank index
/// for mapping `row_id <-> dense_idx` without storing a `Vec<u32>` of present rows.
#[derive(Debug, Clone)]
pub struct PresenceIndex {
    total_rows: usize,
    present: RoaringBitmap,
    all_present: bool,
    row_words: Vec<u64>,
    block_prefix: Vec<u32>,
}

impl PresenceIndex {
    /// Builds a presence index from a pre-populated [`RoaringBitmap`] in `O(N/64)` word-level time.
    pub fn from_bitmap(total_rows: usize, mut present: RoaringBitmap) -> Self {
        present.run_optimize();
        if present.cardinality() == total_rows as u64 {
            return Self {
                total_rows,
                present,
                all_present: true,
                row_words: Vec::new(),
                block_prefix: Vec::new(),
            };
        }

        let num_words = total_rows.div_ceil(64);
        let mut row_words = vec![0u64; num_words];

        // Fill `row_words` directly from containers (word-level copy/fill instead of per-row lookup).
        for (&hi, container) in present.keys.iter().zip(present.containers.iter()) {
            let chunk_base = usize::from(hi) << 16;
            if chunk_base >= total_rows {
                break;
            }
            let max_in_chunk = (total_rows - chunk_base).min(65_536);
            let word_base = chunk_base / 64;
            match container {
                Container::Bitmap(bm) => {
                    let full_words = max_in_chunk / 64;
                    row_words[word_base..word_base + full_words].copy_from_slice(&bm[..full_words]);
                    let rem_bits = max_in_chunk % 64;
                    if rem_bits > 0 {
                        let mask = (1u64 << rem_bits) - 1;
                        row_words[word_base + full_words] |= bm[full_words] & mask;
                    }
                }
                Container::Array(arr) => {
                    for &lo in arr {
                        let r = chunk_base + usize::from(lo);
                        if r >= total_rows {
                            break;
                        }
                        row_words[r / 64] |= 1u64 << (r % 64);
                    }
                }
                Container::Runs(runs) => {
                    for &(s, e) in runs {
                        let start = chunk_base + usize::from(s);
                        if start >= total_rows {
                            break;
                        }
                        let end = (chunk_base + usize::from(e)).min(total_rows - 1);
                        set_range_in_words(&mut row_words, start, end);
                    }
                }
            }
        }

        let num_blocks = total_rows.div_ceil(PRESENCE_BLOCK_ROWS);
        let mut block_prefix = Vec::with_capacity(num_blocks);
        let mut running = 0u32;
        for blk in 0..num_blocks {
            block_prefix.push(running);
            let w0 = blk * PRESENCE_BLOCK_WORDS;
            let w1 = (w0 + PRESENCE_BLOCK_WORDS).min(num_words);
            running += dinkydb_hw::popcnt_u64_slice(&row_words[w0..w1]);
        }

        Self {
            total_rows,
            present,
            all_present: false,
            row_words,
            block_prefix,
        }
    }

    #[inline]
    pub fn bitmap(&self) -> &RoaringBitmap {
        &self.present
    }

    #[inline]
    pub fn total_rows(&self) -> usize {
        self.total_rows
    }

    /// Maps a logical `row_id` to its dense index in `O(1)` time using hardware `POPCNT`/`NEON`.
    #[inline]
    pub fn rank_of(&self, row_id: u32) -> Option<usize> {
        let r = row_id as usize;
        if r >= self.total_rows {
            return None;
        }
        if self.all_present {
            return Some(r);
        }
        let wi = r / 64;
        let bi = r % 64;
        let word = self.row_words[wi];
        if (word & (1u64 << bi)) == 0 {
            return None;
        }
        let blk = r / PRESENCE_BLOCK_ROWS;
        let blk_first_word = blk * PRESENCE_BLOCK_WORDS;
        let mut rank = self.block_prefix[blk] as usize;
        rank += dinkydb_hw::popcnt_u64_slice(&self.row_words[blk_first_word..wi]) as usize;
        let mask = (1u64 << bi) - 1;
        rank += (word & mask).count_ones() as usize;
        Some(rank)
    }

    /// Converts strictly ascending dense indices back into logical `row_id`s, jumping directly
    /// to the first relevant 1024-row block via `block_prefix`.
    pub fn map_dense_to_rows(&self, dense_ids: &[u32]) -> Vec<u32> {
        if dense_ids.is_empty() {
            return Vec::new();
        }
        if self.all_present {
            return dense_ids.to_vec();
        }
        let mut out = Vec::with_capacity(dense_ids.len());
        let first_dense = dense_ids[0];
        // Jump straight to the 1024-row block containing `first_dense` instead of scanning from 0.
        let start_blk = self
            .block_prefix
            .partition_point(|&p| p <= first_dense)
            .saturating_sub(1);
        let start_word = start_blk * PRESENCE_BLOCK_WORDS;
        let mut dense_cursor = self.block_prefix.get(start_blk).copied().unwrap_or(0);
        let mut di = 0usize;

        for (rel_wi, &word) in self.row_words[start_word..].iter().enumerate() {
            if di >= dense_ids.len() {
                break;
            }
            let ones = word.count_ones();
            if ones == 0 {
                continue;
            }
            if dense_cursor + ones <= dense_ids[di] {
                dense_cursor += ones;
                continue;
            }
            let base_row = ((start_word + rel_wi) * 64) as u32;
            let mut rem = word;
            while rem != 0 && di < dense_ids.len() {
                if dense_cursor == dense_ids[di] {
                    out.push(base_row + rem.trailing_zeros());
                    di += 1;
                }
                rem &= rem - 1;
                dense_cursor += 1;
            }
        }
        out
    }

    /// Converts strictly ascending dense indices into a run-optimized [`RoaringBitmap`].
    pub fn map_dense_to_bitmap(&self, dense_ids: &[u32]) -> RoaringBitmap {
        let mut bm = RoaringBitmap::new();
        for row_id in self.map_dense_to_rows(dense_ids) {
            bm.insert(row_id);
        }
        bm.run_optimize();
        bm
    }

    pub fn size_bytes(&self) -> usize {
        self.present.size_bytes() + self.row_words.len() * 8 + self.block_prefix.len() * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roaring_run_optimizes_contiguous_ranges_and_intersects() {
        let mut a = RoaringBitmap::new();
        for i in 1000..20_000u32 {
            a.insert(i);
        }
        a.run_optimize();
        // Contiguous range collapses to a single 4-byte Run container!
        assert!(a.size_bytes() < 32, "size={}", a.size_bytes());
        assert_eq!(a.cardinality(), 19_000);

        let mut b = RoaringBitmap::new();
        for i in (15_000..25_000u32).step_by(2) {
            b.insert(i);
        }
        let inter = a.intersect(&b);
        assert_eq!(inter.cardinality(), 2_500);
        assert!(inter.contains(15_000));
        assert!(!inter.contains(15_001));

        let raw = a.to_bytes();
        assert_eq!(RoaringBitmap::from_bytes(&raw).unwrap(), a);
    }
}
