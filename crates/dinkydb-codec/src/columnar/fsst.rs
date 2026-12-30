//! `FSST`, `FSST+` (shared block prefix), `DICT-FSST`, and compressed-domain `LIKE` / equality
//! (`#![forbid(unsafe_code)]`).
//!
//! Maps frequent 1–8 byte substrings to 1-byte codes (`0..=254`, escape `0xFF`) for fast
//! `O(1)` random-access string decompression, optional shared block prefix stripping (`FSST+`),
//! dictionary deduplication (`DICT-FSST`), and SQL `LIKE` evaluation directly over dictionaries/prefixes.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use crate::columnar::fastlanes::{
    bits_needed_u64, for_each_tile_u64_fastlanes, for_each_u64_fastlanes, pack_u64_fastlanes,
    unpack_u64_fastlanes,
};

const ESCAPE_CODE: u8 = 0xFF;
const MAX_SYMBOLS: usize = 254;
const MAX_SYM_LEN: usize = 8;

/// Non-cryptographic multiplicative hasher for packed `(u64, u8)` FSST training keys
/// (eliminates ~900k `Vec<u8>` heap allocations + SipHash overhead per table train).
#[derive(Default)]
struct FastSymHasher(u64);

impl Hasher for FastSymHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(b);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0 ^ i).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.0 = (self.0 ^ u64::from(i)).wrapping_mul(0x517C_C1B7_2722_0A95);
    }
}

#[inline]
fn load_le_u64_padded(slice: &[u8]) -> u64 {
    if slice.len() >= 8 {
        u64::from_le_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ])
    } else {
        let mut buf = [0u8; 8];
        buf[..slice.len()].copy_from_slice(slice);
        u64::from_le_bytes(buf)
    }
}

#[inline]
const fn len_mask_u64(len: usize) -> u64 {
    if len >= 8 {
        u64::MAX
    } else {
        (1u64 << (len * 8)) - 1
    }
}

/// Static symbol table mapping 1-byte codes (`0..sym_count`) to 1–8 byte substrings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsstTable {
    symbols: Vec<[u8; MAX_SYM_LEN]>,
    sym_words: Vec<u64>,
    lengths: Vec<u8>,
    /// Lookup buckets indexed by first byte -> list of symbol codes sorted longest-first.
    by_first_byte: Vec<Vec<u8>>,
}

impl FsstTable {
    /// Trains an `FSST` symbol table over a sample of byte strings with zero per-window heap allocations.
    pub fn train(samples: &[&[u8]]) -> Self {
        let mut candidates: HashMap<(u64, u8), u32, BuildHasherDefault<FastSymHasher>> =
            HashMap::with_capacity_and_hasher(8192, BuildHasherDefault::default());
        let mut total_bytes = 0usize;
        const SAMPLE_BUDGET: usize = 128 * 1024;

        for &s in samples {
            if total_bytes >= SAMPLE_BUDGET {
                break;
            }
            total_bytes += s.len();
            // Score 2..=8 byte substrings using packed `(u64, u8)` register keys (0 heap allocs!).
            for start in 0..s.len() {
                let rem = &s[start..];
                let max_l = rem.len().min(MAX_SYM_LEN);
                if max_l < 2 {
                    break;
                }
                let word = load_le_u64_padded(rem);
                for len in 2..=max_l {
                    let key = (word & len_mask_u64(len), len as u8);
                    *candidates.entry(key).or_insert(0) += 1;
                }
            }
        }

        // Greedy selection weighted by net byte savings `(freq * (len - 1))`.
        let mut scored: Vec<(usize, u64, u8)> = candidates
            .into_iter()
            .filter_map(|((word, len), freq)| {
                if freq >= 2 {
                    Some(((freq as usize) * (usize::from(len) - 1), word, len))
                } else {
                    None
                }
            })
            .collect();
        scored.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| b.2.cmp(&a.2)));

        let mut symbols = Vec::with_capacity(MAX_SYMBOLS);
        let mut sym_words = Vec::with_capacity(MAX_SYMBOLS);
        let mut lengths = Vec::with_capacity(MAX_SYMBOLS);
        let mut by_first_byte = vec![Vec::new(); 256];

        for (_score, word, len) in scored.into_iter().take(MAX_SYMBOLS) {
            let code = symbols.len() as u8;
            let arr = word.to_le_bytes();
            by_first_byte[usize::from(arr[0])].push(code);
            symbols.push(arr);
            sym_words.push(word);
            lengths.push(len);
        }

        // Ensure longest-match-first per starting byte.
        for bucket in &mut by_first_byte {
            bucket.sort_unstable_by(|&a, &b| lengths[usize::from(b)].cmp(&lengths[usize::from(a)]));
        }

        Self {
            symbols,
            sym_words,
            lengths,
            by_first_byte,
        }
    }

    /// Rebuilds an `FsstTable` directly from deserialized symbol bytes & lengths (zero training).
    pub fn from_raw_parts(symbols: Vec<[u8; MAX_SYM_LEN]>, lengths: Vec<u8>) -> Option<Self> {
        if symbols.len() != lengths.len() || symbols.len() > MAX_SYMBOLS {
            return None;
        }
        let mut sym_words = Vec::with_capacity(symbols.len());
        let mut by_first_byte = vec![Vec::new(); 256];
        for (code, (sym, &len)) in symbols.iter().zip(lengths.iter()).enumerate() {
            let l = usize::from(len);
            if l == 0 || l > MAX_SYM_LEN {
                return None;
            }
            sym_words.push(u64::from_le_bytes(*sym) & len_mask_u64(l));
            by_first_byte[usize::from(sym[0])].push(code as u8);
        }
        for bucket in &mut by_first_byte {
            bucket.sort_unstable_by(|&a, &b| lengths[usize::from(b)].cmp(&lengths[usize::from(a)]));
        }
        Some(Self {
            symbols,
            sym_words,
            lengths,
            by_first_byte,
        })
    }

    /// Serializes the symbol table into `out` (compact, zero-retraining wire format).
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        out.push(self.symbols.len() as u8);
        for (sym, &len) in self.symbols.iter().zip(self.lengths.iter()) {
            out.push(len);
            out.extend_from_slice(&sym[..usize::from(len)]);
        }
    }

    /// Deserializes a symbol table written by [`FsstTable::encode_wire`], advancing `pos`.
    pub fn decode_wire(buf: &[u8], pos: &mut usize) -> Option<Self> {
        if *pos >= buf.len() {
            return None;
        }
        let count = usize::from(buf[*pos]);
        *pos += 1;
        if count > MAX_SYMBOLS {
            return None;
        }
        let mut symbols = Vec::with_capacity(count);
        let mut lengths = Vec::with_capacity(count);
        for _ in 0..count {
            if *pos >= buf.len() {
                return None;
            }
            let len = buf[*pos];
            *pos += 1;
            let l = usize::from(len);
            if l == 0 || l > MAX_SYM_LEN || *pos + l > buf.len() {
                return None;
            }
            let mut arr = [0u8; MAX_SYM_LEN];
            arr[..l].copy_from_slice(&buf[*pos..*pos + l]);
            *pos += l;
            symbols.push(arr);
            lengths.push(len);
        }
        Self::from_raw_parts(symbols, lengths)
    }

    /// Compresses a single byte slice using longest-match `u64` masked word comparisons.
    pub fn compress(&self, input: &[u8], out: &mut Vec<u8>) {
        let mut i = 0usize;
        while i < input.len() {
            let rem = &input[i..];
            let bucket = &self.by_first_byte[usize::from(rem[0])];
            let mut matched = None;
            if !bucket.is_empty() {
                let word = load_le_u64_padded(rem);
                for &code in bucket {
                    let idx = usize::from(code);
                    let len = usize::from(self.lengths[idx]);
                    if len <= rem.len() && (word & len_mask_u64(len)) == self.sym_words[idx] {
                        matched = Some((code, len));
                        break;
                    }
                }
            }
            if let Some((code, len)) = matched {
                out.push(code);
                i += len;
            } else {
                out.push(ESCAPE_CODE);
                out.push(rem[0]);
                i += 1;
            }
        }
    }

    /// Decompresses a single FSST-encoded byte slice, using SIMD `0xFF` escape scanning to
    /// stream escape-free symbol spans without per-byte escape branches.
    pub fn decompress(&self, encoded: &[u8], out: &mut Vec<u8>) {
        let sym_len = self.symbols.len();
        let mut i = 0usize;
        while i < encoded.len() {
            let next_esc = dinkydb_hw::scan_byte(encoded, ESCAPE_CODE, i);
            for &code in &encoded[i..next_esc] {
                let idx = usize::from(code);
                if idx < sym_len {
                    let len = usize::from(self.lengths[idx]);
                    out.extend_from_slice(&self.symbols[idx][..len]);
                }
            }
            if next_esc >= encoded.len() {
                break;
            }
            if next_esc + 1 < encoded.len() {
                out.push(encoded[next_esc + 1]);
            }
            i = next_esc + 2;
        }
    }

    /// Evaluates SQL `LIKE` (`%` = any 0+ bytes, `_` = any 1 byte) directly over FSST codes
    /// by streaming symbol bytes into a bounded NFA without allocating a decompressed `Vec<u8>`.
    pub fn like_encoded(&self, prefix: &[u8], encoded: &[u8], pattern: &[u8]) -> bool {
        let mut state = LikeStreamState::new(pattern);
        for &b in prefix {
            state.step(b);
        }
        let mut i = 0usize;
        while i < encoded.len() {
            let code = encoded[i];
            if code == ESCAPE_CODE {
                if i + 1 < encoded.len() {
                    state.step(encoded[i + 1]);
                }
                i += 2;
            } else {
                let idx = usize::from(code);
                if idx < self.symbols.len() {
                    let len = usize::from(self.lengths[idx]);
                    for &b in &self.symbols[idx][..len] {
                        state.step(b);
                    }
                }
                i += 1;
            }
        }
        state.is_match()
    }

    pub fn size_bytes(&self) -> usize {
        self.symbols.len() * (MAX_SYM_LEN + 1) + 32
    }
}

/// Linear-time streaming SQL `LIKE` NFA (immune to ReDoS backtracking).
///
/// Uses a zero-allocation bit-parallel `u128` Shift-Or NFA for patterns up to 127 bytes
/// (4 bitwise instructions per byte), falling back to `Vec<bool>` only for longer patterns.
enum LikeStreamState<'a> {
    BitParallel {
        char_masks: Box<[u128; 256]>,
        pct_mask: u128,
        accept_bit: u128,
        init_state: u128,
        trailing_pct: bool,
        curr: u128,
    },
    Wide {
        pattern: &'a [u8],
        curr: Vec<bool>,
        next: Vec<bool>,
    },
}

#[inline]
fn close_pct_u128(mut s: u128, pct_mask: u128) -> u128 {
    loop {
        let next = s | ((s & pct_mask) << 1);
        if next == s {
            return s;
        }
        s = next;
    }
}

impl<'a> LikeStreamState<'a> {
    fn new(pattern: &'a [u8]) -> Self {
        let m = pattern.len();
        if m <= 127 {
            let mut char_masks = Box::new([0u128; 256]);
            let mut pct_mask = 0u128;
            for (j, &p) in pattern.iter().enumerate() {
                let bit = 1u128 << j;
                if p == b'%' {
                    pct_mask |= bit;
                } else if p == b'_' {
                    for mask in char_masks.iter_mut() {
                        *mask |= bit;
                    }
                } else {
                    char_masks[usize::from(p)] |= bit;
                }
            }
            let init_state = close_pct_u128(1u128, pct_mask);
            return Self::BitParallel {
                char_masks,
                pct_mask,
                accept_bit: 1u128 << m,
                init_state,
                trailing_pct: pattern.last() == Some(&b'%'),
                curr: init_state,
            };
        }

        let mut curr = vec![false; m + 1];
        curr[0] = true;
        Self::propagate_wildcards(pattern, &mut curr);
        Self::Wide {
            pattern,
            curr,
            next: vec![false; m + 1],
        }
    }

    #[inline]
    fn propagate_wildcards(pattern: &[u8], states: &mut [bool]) {
        for j in 0..pattern.len() {
            if states[j] && pattern[j] == b'%' {
                states[j + 1] = true;
            }
        }
    }

    #[inline]
    fn step(&mut self, byte: u8) {
        match self {
            Self::BitParallel {
                char_masks,
                pct_mask,
                accept_bit,
                trailing_pct,
                curr,
                ..
            } => {
                let c = *curr;
                let stay = c & *pct_mask;
                let advance = (c & char_masks[usize::from(byte)]) << 1;
                let trail = if *trailing_pct { c & *accept_bit } else { 0 };
                *curr = close_pct_u128(stay | advance | trail, *pct_mask);
            }
            Self::Wide {
                pattern,
                curr,
                next,
            } => {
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
                if pattern.last() == Some(&b'%') && curr[pattern.len()] {
                    next[pattern.len()] = true;
                }
                Self::propagate_wildcards(pattern, next);
                std::mem::swap(curr, next);
            }
        }
    }

    #[inline]
    fn reset(&mut self) {
        match self {
            Self::BitParallel {
                init_state, curr, ..
            } => {
                *curr = *init_state;
            }
            Self::Wide { pattern, curr, .. } => {
                curr.fill(false);
                curr[0] = true;
                Self::propagate_wildcards(pattern, curr);
            }
        }
    }

    #[inline]
    fn is_match(&self) -> bool {
        match self {
            Self::BitParallel {
                accept_bit, curr, ..
            } => (*curr & *accept_bit) != 0,
            Self::Wide { pattern, curr, .. } => curr[pattern.len()],
        }
    }
}

/// Fast-path classifier for common wildcard-free or single-substring SQL `LIKE` patterns.
enum FastLikePattern<'a> {
    Exact(&'a [u8]),
    Prefix(&'a [u8]),
    Suffix(&'a [u8]),
    Contains(&'a [u8]),
    MatchAll,
}

impl<'a> FastLikePattern<'a> {
    fn classify(pattern: &'a [u8]) -> Option<Self> {
        if pattern.contains(&b'_') {
            return None;
        }
        let lead = pattern.first() == Some(&b'%');
        let trail = pattern.len() > 1 && pattern.last() == Some(&b'%');
        if pattern.iter().all(|&b| b == b'%') && !pattern.is_empty() {
            return Some(Self::MatchAll);
        }
        let core = match (lead, trail) {
            (true, true) => &pattern[1..pattern.len() - 1],
            (true, false) => &pattern[1..],
            (false, true) => &pattern[..pattern.len() - 1],
            (false, false) => pattern,
        };
        if core.contains(&b'%') {
            return None;
        }
        Some(match (lead, trail) {
            (true, true) => Self::Contains(core),
            (true, false) => Self::Suffix(core),
            (false, true) => Self::Prefix(core),
            (false, false) => Self::Exact(core),
        })
    }

    #[inline]
    fn matches(&self, hay: &[u8]) -> bool {
        match *self {
            Self::MatchAll => true,
            Self::Exact(n) => hay == n,
            Self::Prefix(n) => hay.starts_with(n),
            Self::Suffix(n) => hay.ends_with(n),
            Self::Contains(n) => find_subslice(hay, n),
        }
    }
}

#[inline]
fn find_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    dinkydb_hw::find_subslice(haystack, needle).is_some()
}

/// `FSST+` block: strips the shared common prefix across the block once,
/// then compresses suffixes with an [`FsstTable`] + compact offsets for `O(1)` random access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsstPlusBlock {
    shared_prefix: Vec<u8>,
    table: FsstTable,
    offsets: Vec<u32>,
    data: Vec<u8>,
}

impl FsstPlusBlock {
    pub fn encode(strings: &[&[u8]]) -> Self {
        if strings.is_empty() {
            return Self {
                shared_prefix: Vec::new(),
                table: FsstTable::train(&[]),
                offsets: vec![0],
                data: Vec::new(),
            };
        }

        // Compute longest common prefix across the entire block.
        let mut prefix_len = strings[0].len();
        for &s in &strings[1..] {
            prefix_len = prefix_len.min(s.len());
            let mut k = 0usize;
            while k < prefix_len && strings[0][k] == s[k] {
                k += 1;
            }
            prefix_len = k;
            if prefix_len == 0 {
                break;
            }
        }
        let shared_prefix = strings[0][..prefix_len].to_vec();
        let suffixes: Vec<&[u8]> = strings.iter().map(|&s| &s[prefix_len..]).collect();
        let table = FsstTable::train(&suffixes);

        let mut offsets = Vec::with_capacity(strings.len() + 1);
        let mut data = Vec::new();
        offsets.push(0);
        for &suf in &suffixes {
            table.compress(suf, &mut data);
            offsets.push(data.len() as u32);
        }

        Self {
            shared_prefix,
            table,
            offsets,
            data,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// `O(1)` random-access decompression of element `index`.
    pub fn get(&self, index: usize) -> Option<Vec<u8>> {
        if index >= self.len() {
            return None;
        }
        let lo = self.offsets[index] as usize;
        let hi = self.offsets[index + 1] as usize;
        let mut out = Vec::with_capacity(self.shared_prefix.len() + (hi - lo) * 2);
        out.extend_from_slice(&self.shared_prefix);
        self.table.decompress(&self.data[lo..hi], &mut out);
        Some(out)
    }

    /// Evaluates SQL `LIKE` directly over compressed codes using a fast-path literal substring
    /// matcher (zero per-row heap allocation!) for `%needle%`/`prefix%`/`%suffix`/`exact`,
    /// falling back to a single reused linear-time NFA for arbitrary `_` / multi-`%` patterns.
    pub fn filter_like(&self, pattern: &[u8]) -> Vec<u32> {
        let mut matches = Vec::new();
        let fast = FastLikePattern::classify(pattern);
        if let Some(fp) = fast {
            // O(1) shared-prefix short-circuit for Exact / Prefix / MatchAll patterns!
            match fp {
                FastLikePattern::MatchAll => return (0..self.len() as u32).collect(),
                FastLikePattern::Exact(target) => {
                    if !target.starts_with(&self.shared_prefix) {
                        return Vec::new();
                    }
                }
                FastLikePattern::Prefix(pref) => {
                    let cmp_len = pref.len().min(self.shared_prefix.len());
                    if pref[..cmp_len] != self.shared_prefix[..cmp_len] {
                        return Vec::new();
                    }
                    if pref.len() <= self.shared_prefix.len() {
                        return (0..self.len() as u32).collect();
                    }
                }
                FastLikePattern::Suffix(_) | FastLikePattern::Contains(_) => {}
            }
            let mut scratch = Vec::with_capacity(self.shared_prefix.len() + 64);
            for i in 0..self.len() {
                scratch.clear();
                scratch.extend_from_slice(&self.shared_prefix);
                let lo = self.offsets[i] as usize;
                let hi = self.offsets[i + 1] as usize;
                self.table.decompress(&self.data[lo..hi], &mut scratch);
                if fp.matches(&scratch) {
                    matches.push(i as u32);
                }
            }
            return matches;
        }

        let mut state = LikeStreamState::new(pattern);
        for i in 0..self.len() {
            state.reset();
            for &b in &self.shared_prefix {
                state.step(b);
            }
            let lo = self.offsets[i] as usize;
            let hi = self.offsets[i + 1] as usize;
            let enc = &self.data[lo..hi];
            let mut pos = 0usize;
            while pos < enc.len() {
                let code = enc[pos];
                if code == ESCAPE_CODE {
                    if pos + 1 < enc.len() {
                        state.step(enc[pos + 1]);
                    }
                    pos += 2;
                } else {
                    let idx = usize::from(code);
                    if idx < self.table.symbols.len() {
                        let slen = usize::from(self.table.lengths[idx]);
                        for &b in &self.table.symbols[idx][..slen] {
                            state.step(b);
                        }
                    }
                    pos += 1;
                }
            }
            if state.is_match() {
                matches.push(i as u32);
            }
        }
        matches
    }

    /// Serializes the `FSST+` block verbatim without decompressing or retraining.
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.shared_prefix.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.shared_prefix);
        self.table.encode_wire(out);
        out.extend_from_slice(&(self.offsets.len() as u32).to_le_bytes());
        for &o in &self.offsets {
            out.extend_from_slice(&o.to_le_bytes());
        }
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
    }

    /// Deserializes an `FSST+` block written by [`FsstPlusBlock::encode_wire`], advancing `pos`.
    pub fn decode_wire(buf: &[u8], pos: &mut usize) -> Option<Self> {
        let read_u32 = |buf: &[u8], pos: &mut usize| -> Option<u32> {
            if *pos + 4 > buf.len() {
                return None;
            }
            let v = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?);
            *pos += 4;
            Some(v)
        };
        let plen = read_u32(buf, pos)? as usize;
        if *pos + plen > buf.len() {
            return None;
        }
        let shared_prefix = buf[*pos..*pos + plen].to_vec();
        *pos += plen;
        let table = FsstTable::decode_wire(buf, pos)?;
        let olen = read_u32(buf, pos)? as usize;
        if olen == 0 || *pos + olen.checked_mul(4)? > buf.len() {
            return None;
        }
        let mut offsets = Vec::with_capacity(olen);
        for _ in 0..olen {
            offsets.push(read_u32(buf, pos)?);
        }
        let dlen = read_u32(buf, pos)? as usize;
        if *pos + dlen > buf.len() {
            return None;
        }
        let data = buf[*pos..*pos + dlen].to_vec();
        *pos += dlen;
        if offsets.last().copied().unwrap_or(0) as usize > data.len() {
            return None;
        }
        Some(Self {
            shared_prefix,
            table,
            offsets,
            data,
        })
    }

    pub fn size_bytes(&self) -> usize {
        self.shared_prefix.len()
            + self.table.size_bytes()
            + self.offsets.len() * 4
            + self.data.len()
            + 32
    }
}

/// `DICT-FSST` block: deduplicates strings into a compact [`FsstPlusBlock`] dictionary and
/// packs per-row dictionary codes with FastLanes bit-packing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DictFsstBlock {
    len: usize,
    code_bit_width: u8,
    packed_codes: Vec<u64>,
    dict: FsstPlusBlock,
}

impl DictFsstBlock {
    pub fn encode(strings: &[&[u8]]) -> Self {
        let mut dict_map: HashMap<&[u8], u64> = HashMap::new();
        let mut unique: Vec<&[u8]> = Vec::new();
        let mut codes = Vec::with_capacity(strings.len());

        for &s in strings {
            let code = *dict_map.entry(s).or_insert_with(|| {
                let id = unique.len() as u64;
                unique.push(s);
                id
            });
            codes.push(code);
        }

        let code_bit_width = bits_needed_u64(unique.len().saturating_sub(1) as u64);
        let packed_codes = pack_u64_fastlanes(&codes, code_bit_width).unwrap_or_default();
        let dict = FsstPlusBlock::encode(&unique);

        Self {
            len: strings.len(),
            code_bit_width,
            packed_codes,
            dict,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn unique_count(&self) -> usize {
        self.dict.len()
    }

    /// Point-reads row `idx` in `O(1)` without decoding the whole block.
    #[inline]
    pub fn get(&self, idx: usize) -> Option<Vec<u8>> {
        if idx >= self.len {
            return None;
        }
        let code = crate::columnar::fastlanes::get_u64_fastlanes(
            &self.packed_codes,
            self.len,
            self.code_bit_width,
            idx,
        );
        self.dict.get(code as usize)
    }

    /// Evaluates exact byte equality directly against the unique dictionary (immune to `%`/`_` wildcards).
    pub fn filter_eq(&self, target: &[u8]) -> Vec<u32> {
        if !target.starts_with(&self.dict.shared_prefix) {
            return Vec::new();
        }
        let target_suffix = &target[self.dict.shared_prefix.len()..];
        let mut scratch = Vec::with_capacity(target_suffix.len() + 16);
        let mut target_id = None;
        for id in 0..self.dict.len() {
            scratch.clear();
            let lo = self.dict.offsets[id] as usize;
            let hi = self.dict.offsets[id + 1] as usize;
            self.dict
                .table
                .decompress(&self.dict.data[lo..hi], &mut scratch);
            if scratch.as_slice() == target_suffix {
                target_id = Some(id as u64);
                break;
            }
        }
        let Some(match_id) = target_id else {
            return Vec::new();
        };
        let mut rows = Vec::new();
        let _ = for_each_tile_u64_fastlanes(
            &self.packed_codes,
            self.len,
            self.code_bit_width,
            |base, tile| {
                dinkydb_hw::filter_range_u64_indices(
                    tile,
                    base as u32,
                    match_id,
                    match_id,
                    &mut rows,
                );
            },
        );
        rows
    }

    /// Serializes this `DICT-FSST` block directly without decoding rows or retraining FSST.
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len as u32).to_le_bytes());
        out.push(self.code_bit_width);
        out.extend_from_slice(&(self.packed_codes.len() as u32).to_le_bytes());
        for &w in &self.packed_codes {
            out.extend_from_slice(&w.to_le_bytes());
        }
        self.dict.encode_wire(out);
    }

    /// Deserializes a `DICT-FSST` block written by [`DictFsstBlock::encode_wire`], advancing `pos`.
    pub fn decode_wire(buf: &[u8], pos: &mut usize) -> Option<Self> {
        if *pos + 9 > buf.len() {
            return None;
        }
        let len = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
        *pos += 4;
        let code_bit_width = buf[*pos];
        *pos += 1;
        if code_bit_width > 64 {
            return None;
        }
        let nwords = u32::from_le_bytes(buf[*pos..*pos + 4].try_into().ok()?) as usize;
        *pos += 4;
        if *pos + nwords.checked_mul(8)? > buf.len() {
            return None;
        }
        let mut packed_codes = Vec::with_capacity(nwords);
        for _ in 0..nwords {
            packed_codes.push(u64::from_le_bytes(buf[*pos..*pos + 8].try_into().ok()?));
            *pos += 8;
        }
        let dict = FsstPlusBlock::decode_wire(buf, pos)?;
        Some(Self {
            len,
            code_bit_width,
            packed_codes,
            dict,
        })
    }

    /// Decodes all rows in order, decompressing each unique dictionary entry only once.
    pub fn decode_all(&self) -> Vec<Vec<u8>> {
        let decoded_dict: Vec<Vec<u8>> = (0..self.dict.len())
            .map(|id| self.dict.get(id).unwrap_or_default())
            .collect();
        let codes = unpack_u64_fastlanes(&self.packed_codes, self.len, self.code_bit_width)
            .unwrap_or_default();
        codes
            .into_iter()
            .map(|c| decoded_dict.get(c as usize).cloned().unwrap_or_default())
            .collect()
    }

    /// Evaluates SQL `LIKE` once per *unique* dictionary entry, then scans FastLanes packed
    /// codes in-place via stack `[u64; 1024]` tiles (zero per-block heap allocation!).
    pub fn filter_like(&self, pattern: &[u8]) -> Vec<u32> {
        let matching_dict_ids = self.dict.filter_like(pattern);
        if matching_dict_ids.is_empty() {
            return Vec::new();
        }
        let mut bitmap = vec![false; self.dict.len()];
        for id in matching_dict_ids {
            bitmap[id as usize] = true;
        }
        let mut rows = Vec::new();
        let _ = for_each_u64_fastlanes(
            &self.packed_codes,
            self.len,
            self.code_bit_width,
            |row_idx, c| {
                if bitmap.get(c as usize).copied().unwrap_or(false) {
                    rows.push(row_idx as u32);
                }
            },
        );
        rows
    }

    pub fn size_bytes(&self) -> usize {
        self.packed_codes.len() * 8 + self.dict.size_bytes() + 24
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsst_plus_and_dict_fsst_compress_urls_and_evaluate_like() {
        let urls: Vec<String> = (0..1000)
            .map(|i| {
                let kind = if i % 5 == 0 { "ads" } else { "cdn" };
                format!(
                    "https://telemetry.example.org/v2/{kind}/node-{}/metrics.json",
                    i % 40
                )
            })
            .collect();
        let refs: Vec<&[u8]> = urls.iter().map(String::as_bytes).collect();
        let raw_bytes: usize = refs.iter().map(|s| s.len()).sum();

        let fp = FsstPlusBlock::encode(&refs);
        assert!(
            fp.size_bytes() < raw_bytes / 3,
            "fsst+={} vs raw={}",
            fp.size_bytes(),
            raw_bytes
        );
        assert_eq!(fp.get(0).unwrap(), refs[0]);
        assert_eq!(fp.get(999).unwrap(), refs[999]);

        let df = DictFsstBlock::encode(&refs);
        assert_eq!(df.unique_count(), 40);
        assert!(
            df.size_bytes() < raw_bytes / 15,
            "dict_fsst={} vs raw={}",
            df.size_bytes(),
            raw_bytes
        );

        let matches = df.filter_like(b"%/ads/node-1%");
        let expected: Vec<u32> = urls
            .iter()
            .enumerate()
            .filter_map(|(i, u)| u.contains("/ads/node-1").then_some(i as u32))
            .collect();
        assert_eq!(matches, expected);
    }
}
