//! Block-Max WAND BM25 full-text search index with rank-safe block skipping.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

use crate::ScoredDoc;

/// Number of postings stored per skip block.
pub const BLOCK_SIZE: usize = 64;

/// Default BM25 term-frequency saturation parameter.
pub const DEFAULT_K1: f32 = 1.2;

/// Default BM25 document-length normalization parameter.
pub const DEFAULT_B: f32 = 0.75;

/// Small relative margin protecting IEEE-754 rounding from false block skips.
const SCORE_EPS_REL: f32 = 1e-5;
const SCORE_EPS_ABS: f32 = 1e-6;

/// Minimal common English stopwords skipped when `skip_stopwords` is enabled.
const STOPWORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has", "in", "is", "it", "of",
    "on", "or", "that", "the", "to", "was", "were", "will", "with",
];

/// Tokenizes `text` into lowercased Unicode alphanumeric tokens, optionally dropping stopwords.
/// Uses a SIMD ASCII lowercase fast path (`dinkydb_hw::ascii_to_lowercase_in_place`) for pure-ASCII text.
pub fn tokenize(text: &str, skip_stopwords: bool) -> Vec<String> {
    if text.is_ascii() {
        let mut buf = text.as_bytes().to_vec();
        dinkydb_hw::ascii_to_lowercase_in_place(&mut buf);
        let mut tokens = Vec::new();
        let mut start: Option<usize> = None;
        for (idx, &b) in buf.iter().enumerate() {
            if b.is_ascii_alphanumeric() {
                if start.is_none() {
                    start = Some(idx);
                }
            } else if let Some(s) = start.take() {
                // SAFETY-FREE: `buf` came from valid ASCII UTF-8 and `ascii_to_lowercase_in_place` preserves ASCII.
                if let Ok(tok_str) = std::str::from_utf8(&buf[s..idx]) {
                    if !skip_stopwords || !is_stopword(tok_str) {
                        tokens.push(tok_str.to_owned());
                    }
                }
            }
        }
        if let Some(s) = start {
            if let Ok(tok_str) = std::str::from_utf8(&buf[s..]) {
                if !skip_stopwords || !is_stopword(tok_str) {
                    tokens.push(tok_str.to_owned());
                }
            }
        }
        return tokens;
    }

    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;

    for (idx, ch) in text.char_indices() {
        if ch.is_alphanumeric() {
            if start.is_none() {
                start = Some(idx);
            }
        } else if let Some(s) = start.take() {
            let tok = text[s..idx].to_lowercase();
            if !skip_stopwords || !is_stopword(&tok) {
                tokens.push(tok);
            }
        }
    }
    if let Some(s) = start {
        let tok = text[s..].to_lowercase();
        if !skip_stopwords || !is_stopword(&tok) {
            tokens.push(tok);
        }
    }
    tokens
}

#[inline]
fn is_stopword(tok: &str) -> bool {
    STOPWORDS.binary_search(&tok).is_ok()
}

/// Single document-term posting entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Posting {
    pub doc_id: u64,
    pub tf: u32,
}

/// Fixed-capacity posting block carrying skip metadata `(max_doc_id, block_max_bm25_score)`.
#[derive(Debug, Clone)]
pub struct PostingBlock {
    pub max_doc_id: u64,
    pub block_max_bm25_score: f32,
    block_max_tf_norm: f32,
    postings: Vec<Posting>,
}

impl PostingBlock {
    #[inline]
    fn min_doc_id(&self) -> u64 {
        self.postings[0].doc_id
    }

    #[inline]
    fn postings(&self) -> &[Posting] {
        &self.postings
    }
}

#[derive(Debug, Clone)]
struct PostingList {
    df: usize,
    list_max_tf_norm: f32,
    blocks: Vec<PostingBlock>,
}

impl PostingList {
    fn new() -> Self {
        Self {
            df: 0,
            list_max_tf_norm: 0.0,
            blocks: Vec::new(),
        }
    }

    fn recompute_list_max(&mut self) {
        self.list_max_tf_norm = self
            .blocks
            .iter()
            .map(|b| b.block_max_tf_norm)
            .fold(0.0_f32, f32::max);
    }
}

/// Diagnostics collected during a Block-Max WAND query evaluation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bm25SearchStats {
    /// Total documents fully scored against the query.
    pub docs_evaluated: usize,
    /// Number of posting blocks skipped without decoding postings.
    pub blocks_skipped: usize,
    /// Number of posting blocks entered for candidate evaluation.
    pub blocks_visited: usize,
    /// Sum of posting block counts across all matched query terms.
    pub total_query_blocks: usize,
}

impl Bm25SearchStats {
    /// Fraction of query blocks skipped (`0.0..=1.0`).
    pub fn block_skip_ratio(&self) -> f64 {
        if self.total_query_blocks == 0 {
            0.0
        } else {
            (self.blocks_skipped as f64 / self.total_query_blocks as f64).clamp(0.0, 1.0)
        }
    }
}

/// Min-heap entry keeping the top-`k` best documents (`score desc, doc_id asc`).
#[derive(Debug, Clone, Copy, PartialEq)]
struct HeapEntry {
    score: f32,
    doc_id: u64,
}

impl Eq for HeapEntry {}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse order so BinaryHeap pops the worst candidate (lowest score, highest doc_id).
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| self.doc_id.cmp(&other.doc_id))
    }
}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct TermCursor<'a> {
    list: &'a PostingList,
    block_idx: usize,
    pos_in_block: usize,
    weight: f32,
    list_max: f32,
    cur_doc: Option<u64>,
    cur_tf: u32,
    cur_block_max_doc: u64,
    cur_block_ub: f32,
    ub_scale: f32,
}

impl<'a> TermCursor<'a> {
    fn new(list: &'a PostingList, weight: f32, ub_scale: f32) -> Self {
        let mut cursor = Self {
            list,
            block_idx: 0,
            pos_in_block: 0,
            weight,
            list_max: pad_ub(weight * list.list_max_tf_norm * ub_scale),
            cur_doc: None,
            cur_tf: 0,
            cur_block_max_doc: 0,
            cur_block_ub: 0.0,
            ub_scale,
        };
        cursor.sync_current();
        cursor
    }

    #[inline]
    fn block_ub(&self, b_idx: usize) -> f32 {
        pad_ub(self.weight * self.list.blocks[b_idx].block_max_tf_norm * self.ub_scale)
    }

    #[inline]
    fn sync_current(&mut self) {
        if self.block_idx >= self.list.blocks.len() {
            self.cur_doc = None;
            return;
        }
        let block = &self.list.blocks[self.block_idx];
        let p = block.postings[self.pos_in_block];
        self.cur_doc = Some(p.doc_id);
        self.cur_tf = p.tf;
        self.cur_block_max_doc = block.max_doc_id;
        self.cur_block_ub = self.block_ub(self.block_idx);
    }

    /// Advances the cursor to the first posting with `doc_id >= target`, counting skipped blocks.
    fn advance_to(&mut self, target: u64, stats: &mut Bm25SearchStats) {
        if self.block_idx >= self.list.blocks.len() {
            self.cur_doc = None;
            return;
        }
        if let Some(d) = self.cur_doc {
            if d >= target {
                return;
            }
        }

        // Skip entire blocks whose max_doc_id is strictly less than target.
        while self.block_idx < self.list.blocks.len()
            && self.list.blocks[self.block_idx].max_doc_id < target
        {
            stats.blocks_skipped += 1;
            self.block_idx += 1;
            self.pos_in_block = 0;
        }

        if self.block_idx >= self.list.blocks.len() {
            self.cur_doc = None;
            return;
        }

        let block = &self.list.blocks[self.block_idx];
        let start = self.pos_in_block;
        let rel = block.postings[start..].partition_point(|p| p.doc_id < target);
        self.pos_in_block = start + rel;
        if self.pos_in_block >= block.postings.len() {
            self.block_idx += 1;
            self.pos_in_block = 0;
        } else if start == 0 {
            stats.blocks_visited += 1;
        }
        self.sync_current();
    }

    /// Returns `(upper_bound_at_doc, valid_through_doc_id)` for a doc `>= cur_doc`.
    ///
    /// If `doc_id` falls in a gap strictly before a block's minimum doc id, the term cannot
    /// match `doc_id` so the bound is `0.0` valid through `block.min_doc_id() - 1`.
    fn shallow_block_bound(&self, doc_id: u64) -> (f32, u64) {
        if self.block_idx >= self.list.blocks.len() {
            return (0.0, u64::MAX);
        }
        if doc_id <= self.cur_block_max_doc {
            let block = &self.list.blocks[self.block_idx];
            if doc_id < block.min_doc_id() {
                return (0.0, block.min_doc_id().saturating_sub(1));
            }
            return (self.cur_block_ub, self.cur_block_max_doc);
        }
        let rel = self.list.blocks[self.block_idx..].partition_point(|b| b.max_doc_id < doc_id);
        let b_idx = self.block_idx + rel;
        if b_idx >= self.list.blocks.len() {
            return (0.0, u64::MAX);
        }
        let block = &self.list.blocks[b_idx];
        if doc_id < block.min_doc_id() {
            return (0.0, block.min_doc_id().saturating_sub(1));
        }
        (self.block_ub(b_idx), block.max_doc_id)
    }
}

#[inline]
fn pad_ub(v: f32) -> f32 {
    v + v * SCORE_EPS_REL + SCORE_EPS_ABS
}

#[inline]
fn idf(doc_count: usize, df: usize) -> f32 {
    let n = doc_count as f32;
    let d = df as f32;
    (1.0 + (n - d + 0.5) / (d + 0.5)).ln()
}

#[inline]
fn tf_norm(tf: u32, doc_len: u32, avgdl: f32, k1: f32, b: f32) -> f32 {
    let tf_f = tf as f32;
    let safe_avg = avgdl.max(1.0);
    let denom = tf_f + k1 * (1.0 - b + b * (doc_len as f32) / safe_avg);
    (tf_f * (k1 + 1.0)) / denom.max(f32::EPSILON)
}

/// Incremental BM25 full-text index partitioned into `BLOCK_SIZE = 64` skip blocks.
#[derive(Debug, Clone)]
pub struct Bm25Index {
    k1: f32,
    b: f32,
    skip_stopwords: bool,
    doc_count: usize,
    total_doc_len: u64,
    /// Reference average document length used to compute cached `block_max_tf_norm`.
    /// When live `avgdl > avgdl_ref`, upper bounds are multiplied by `avgdl / avgdl_ref`
    /// so block skipping remains strictly rank-safe across arbitrary incremental inserts.
    avgdl_ref: f32,
    doc_lengths: HashMap<u64, u32>,
    doc_terms: HashMap<u64, Vec<String>>,
    inverted: HashMap<String, PostingList>,
}

impl Default for Bm25Index {
    fn default() -> Self {
        Self::new()
    }
}

impl Bm25Index {
    /// Creates an empty BM25 index with `k1 = 1.2`, `b = 0.75`, and stopword filtering disabled.
    pub fn new() -> Self {
        Self::with_options(DEFAULT_K1, DEFAULT_B, false)
    }

    /// Creates an empty BM25 index with custom BM25 parameters and stopword setting.
    pub fn with_options(k1: f32, b: f32, skip_stopwords: bool) -> Self {
        Self {
            k1: k1.max(0.0),
            b: b.clamp(0.0, 1.0),
            skip_stopwords,
            doc_count: 0,
            total_doc_len: 0,
            avgdl_ref: 1.0,
            doc_lengths: HashMap::new(),
            doc_terms: HashMap::new(),
            inverted: HashMap::new(),
        }
    }

    /// Number of indexed live documents.
    #[inline]
    pub fn len(&self) -> usize {
        self.doc_count
    }

    /// Returns `true` when no documents are indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.doc_count == 0
    }

    /// Number of distinct terms in the inverted index.
    #[inline]
    pub fn term_count(&self) -> usize {
        self.inverted.len()
    }

    /// Returns the document length of `doc_id`, if indexed.
    #[inline]
    pub fn doc_len(&self, doc_id: u64) -> Option<u32> {
        self.doc_lengths.get(&doc_id).copied()
    }

    /// Average document length across indexed documents.
    #[inline]
    pub fn avgdl(&self) -> f32 {
        if self.doc_count == 0 {
            1.0
        } else {
            (self.total_doc_len as f32 / self.doc_count as f32).max(1.0)
        }
    }

    /// Indexes or replaces `doc_id` with `text`.
    pub fn index_doc(&mut self, doc_id: u64, text: &str) {
        if self.doc_lengths.contains_key(&doc_id) {
            self.remove_doc(doc_id);
        }

        let tokens = tokenize(text, self.skip_stopwords);
        let dl = tokens.len() as u32;
        let mut freqs: HashMap<String, u32> = HashMap::new();
        for tok in tokens {
            *freqs.entry(tok).or_insert(0) += 1;
        }

        self.doc_lengths.insert(doc_id, dl);
        self.total_doc_len += dl as u64;
        self.doc_count += 1;

        if self.doc_count == 1 {
            self.avgdl_ref = self.avgdl();
        }

        let mut unique_terms = Vec::with_capacity(freqs.len());
        let avg_ref = self.avgdl_ref;
        let k1 = self.k1;
        let b = self.b;

        for (term, tf) in freqs {
            unique_terms.push(term.clone());
            let list = self.inverted.entry(term).or_insert_with(PostingList::new);
            let posting = Posting { doc_id, tf };
            let posting_tf_norm = tf_norm(tf, dl, avg_ref, k1, b);
            insert_posting(
                list,
                posting,
                posting_tf_norm,
                &self.doc_lengths,
                avg_ref,
                k1,
                b,
            );
            list.df += 1;
            if posting_tf_norm > list.list_max_tf_norm {
                list.list_max_tf_norm = posting_tf_norm;
            }
            let term_idf = idf(self.doc_count, list.df);
            for blk in &mut list.blocks {
                blk.block_max_bm25_score = term_idf * blk.block_max_tf_norm;
            }
        }

        self.doc_terms.insert(doc_id, unique_terms);

        // Keep avgdl_ref close to live avgdl so upper bounds remain razor-tight.
        let live_avg = self.avgdl();
        if self.doc_count >= 16
            && (live_avg > self.avgdl_ref * 1.25 || live_avg < self.avgdl_ref * 0.8)
        {
            self.refresh_block_scores();
        }
    }

    /// Removes `doc_id` from the index, returning `true` if it was present.
    pub fn remove_doc(&mut self, doc_id: u64) -> bool {
        let Some(dl) = self.doc_lengths.remove(&doc_id) else {
            return false;
        };
        let terms = self.doc_terms.remove(&doc_id).unwrap_or_default();
        self.total_doc_len = self.total_doc_len.saturating_sub(dl as u64);
        self.doc_count = self.doc_count.saturating_sub(1);

        let avg_ref = self.avgdl_ref;
        let k1 = self.k1;
        let b = self.b;

        for term in terms {
            let mut remove_list = false;
            if let Some(list) = self.inverted.get_mut(&term) {
                if remove_posting(list, doc_id, &self.doc_lengths, avg_ref, k1, b) {
                    list.df = list.df.saturating_sub(1);
                }
                if list.df == 0 || list.blocks.is_empty() {
                    remove_list = true;
                }
            }
            if remove_list {
                self.inverted.remove(&term);
            }
        }

        if self.doc_count == 0 {
            self.avgdl_ref = 1.0;
        }
        true
    }

    /// Recomputes cached `block_max_tf_norm` and `block_max_bm25_score` against live corpus stats.
    pub fn refresh_block_scores(&mut self) {
        let avg = self.avgdl();
        self.avgdl_ref = avg;
        let doc_count = self.doc_count;
        let k1 = self.k1;
        let b = self.b;
        let doc_lengths = &self.doc_lengths;

        for list in self.inverted.values_mut() {
            let term_idf = idf(doc_count, list.df);
            let mut list_max = 0.0_f32;
            for block in &mut list.blocks {
                let mut bmax = 0.0_f32;
                for p in &block.postings {
                    let dl = doc_lengths.get(&p.doc_id).copied().unwrap_or(0);
                    let score = tf_norm(p.tf, dl, avg, k1, b);
                    if score > bmax {
                        bmax = score;
                    }
                }
                block.block_max_tf_norm = bmax;
                block.block_max_bm25_score = term_idf * bmax;
                if bmax > list_max {
                    list_max = bmax;
                }
            }
            list.list_max_tf_norm = list_max;
        }
    }

    /// Evaluates top-`k` BM25 matches using rank-safe Block-Max WAND.
    ///
    /// Results are sorted descending by exact BM25 score (`ScoredDoc::score`),
    /// breaking ties ascending by `doc_id`.
    pub fn search_bm25(&self, query: &str, k: usize) -> Vec<ScoredDoc> {
        self.search_bm25_with_stats(query, k).0
    }

    /// Evaluates top-`k` BM25 matches and returns block-skip diagnostics.
    pub fn search_bm25_with_stats(
        &self,
        query: &str,
        k: usize,
    ) -> (Vec<ScoredDoc>, Bm25SearchStats) {
        let mut stats = Bm25SearchStats::default();
        if k == 0 || self.doc_count == 0 {
            return (Vec::new(), stats);
        }

        let tokens = tokenize(query, self.skip_stopwords);
        if tokens.is_empty() {
            return (Vec::new(), stats);
        }

        // Accumulate duplicate query terms into per-term IDF weights.
        let mut term_counts: HashMap<String, u32> = HashMap::new();
        for tok in tokens {
            *term_counts.entry(tok).or_insert(0) += 1;
        }

        let avgdl = self.avgdl();
        // Lemma: scaling cached tf_norm(avgdl_ref) by max(1.0, avgdl / avgdl_ref) is always >= tf_norm(avgdl).
        let ub_scale = if avgdl > self.avgdl_ref {
            avgdl / self.avgdl_ref.max(f32::EPSILON)
        } else {
            1.0
        };

        let mut cursors: Vec<TermCursor<'_>> = Vec::with_capacity(term_counts.len());
        for (term, count) in term_counts {
            if let Some(list) = self.inverted.get(&term) {
                if !list.blocks.is_empty() {
                    let weight = (count as f32) * idf(self.doc_count, list.df);
                    stats.total_query_blocks += list.blocks.len();
                    cursors.push(TermCursor::new(list, weight, ub_scale));
                }
            }
        }
        if cursors.is_empty() {
            return (Vec::new(), stats);
        }

        let mut heap: BinaryHeap<HeapEntry> = BinaryHeap::with_capacity(k);

        loop {
            // Drop exhausted posting lists.
            cursors.retain(|c| c.cur_doc.is_some());
            if cursors.is_empty() {
                break;
            }
            cursors.sort_unstable_by_key(|c| c.cur_doc.unwrap());

            let full = heap.len() == k;
            let threshold = if full {
                heap.peek().unwrap().score
            } else {
                0.0
            };

            // 1. Select pivot term using global per-term upper bounds.
            let pivot_idx = if !full {
                0
            } else {
                let mut sum_ub = 0.0_f32;
                let mut found = None;
                for (i, c) in cursors.iter().enumerate() {
                    sum_ub += c.list_max;
                    if sum_ub >= threshold {
                        found = Some(i);
                        break;
                    }
                }
                match found {
                    Some(i) => i,
                    None => break,
                }
            };

            let pivot_doc = cursors[pivot_idx].cur_doc.unwrap();
            let mut last_pivot = pivot_idx;
            while last_pivot + 1 < cursors.len()
                && cursors[last_pivot + 1].cur_doc == Some(pivot_doc)
            {
                last_pivot += 1;
            }

            // 2. If heap is full, verify block-max upper bound covering pivot_doc before scoring.
            if full {
                let mut block_sum = 0.0_f32;
                let mut min_valid_end = u64::MAX;
                for c in &cursors[..=last_pivot] {
                    let (ub, valid_end) = c.shallow_block_bound(pivot_doc);
                    block_sum += ub;
                    if valid_end < min_valid_end {
                        min_valid_end = valid_end;
                    }
                }

                if block_sum < threshold {
                    let next_term_doc = cursors
                        .get(last_pivot + 1)
                        .and_then(|c| c.cur_doc)
                        .unwrap_or(u64::MAX);
                    let after_block = min_valid_end.saturating_add(1);
                    let skip_target = after_block
                        .min(next_term_doc)
                        .max(pivot_doc.saturating_add(1));

                    // Advance the highest-upper-bound cursor among 0..=last_pivot to skip_target.
                    let adv_idx = (0..=last_pivot)
                        .max_by(|&a, &b| cursors[a].list_max.total_cmp(&cursors[b].list_max))
                        .unwrap();
                    cursors[adv_idx].advance_to(skip_target, &mut stats);
                    continue;
                }
            }

            // 3. Evaluate pivot_doc when all leading cursors align on it; otherwise advance one cursor.
            if cursors[0].cur_doc == Some(pivot_doc) {
                let dl = self.doc_lengths.get(&pivot_doc).copied().unwrap_or(0);
                let mut score = 0.0_f32;
                stats.docs_evaluated += 1;
                let next_doc = pivot_doc.checked_add(1);

                for c in &mut cursors[..=last_pivot] {
                    if c.cur_doc == Some(pivot_doc) {
                        score += c.weight * tf_norm(c.cur_tf, dl, avgdl, self.k1, self.b);
                        match next_doc {
                            Some(t) => c.advance_to(t, &mut stats),
                            None => c.cur_doc = None,
                        }
                    }
                }

                let entry = HeapEntry {
                    score,
                    doc_id: pivot_doc,
                };
                if heap.len() < k {
                    heap.push(entry);
                } else if entry < *heap.peek().unwrap() {
                    heap.pop();
                    heap.push(entry);
                }
            } else {
                // Advance the highest-upper-bound cursor strictly behind pivot_doc.
                let adv_idx = (0..pivot_idx)
                    .filter(|&i| cursors[i].cur_doc.unwrap() < pivot_doc)
                    .max_by(|&a, &b| cursors[a].list_max.total_cmp(&cursors[b].list_max))
                    .unwrap_or(0);
                cursors[adv_idx].advance_to(pivot_doc, &mut stats);
            }
        }

        let mut results: Vec<ScoredDoc> = heap
            .into_iter()
            .map(|e| ScoredDoc {
                doc_id: e.doc_id,
                score: e.score,
            })
            .collect();
        results.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        (results, stats)
    }

    /// Returns the number of posting blocks currently stored for `term`.
    pub fn block_count_for_term(&self, term: &str) -> usize {
        self.inverted.get(term).map(|l| l.blocks.len()).unwrap_or(0)
    }

    /// Read-only inspection of a term's posting blocks `(max_doc_id, block_max_bm25_score, len)`.
    pub fn term_block_summaries(&self, term: &str) -> Vec<(u64, f32, usize)> {
        let Some(list) = self.inverted.get(term) else {
            return Vec::new();
        };
        let term_idf = idf(self.doc_count, list.df);
        list.blocks
            .iter()
            .map(|b| {
                (
                    b.max_doc_id,
                    term_idf * b.block_max_tf_norm,
                    b.postings().len(),
                )
            })
            .collect()
    }
}

fn recompute_block_meta(
    block: &mut PostingBlock,
    doc_lengths: &HashMap<u64, u32>,
    avg_ref: f32,
    k1: f32,
    b: f32,
) {
    block.max_doc_id = block.postings.last().map(|p| p.doc_id).unwrap_or(0);
    let mut max_tf = 0.0_f32;
    for p in &block.postings {
        let dl = doc_lengths.get(&p.doc_id).copied().unwrap_or(0);
        let s = tf_norm(p.tf, dl, avg_ref, k1, b);
        if s > max_tf {
            max_tf = s;
        }
    }
    block.block_max_tf_norm = max_tf;
    block.block_max_bm25_score = max_tf;
}

fn insert_posting(
    list: &mut PostingList,
    posting: Posting,
    posting_tf_norm: f32,
    doc_lengths: &HashMap<u64, u32>,
    avg_ref: f32,
    k1: f32,
    b: f32,
) {
    if list.blocks.is_empty() {
        list.blocks.push(PostingBlock {
            max_doc_id: posting.doc_id,
            block_max_bm25_score: posting_tf_norm,
            block_max_tf_norm: posting_tf_norm,
            postings: vec![posting],
        });
        return;
    }

    // Fast path for monotonically increasing doc_ids.
    let last_idx = list.blocks.len() - 1;
    if posting.doc_id > list.blocks[last_idx].max_doc_id {
        if list.blocks[last_idx].postings.len() < BLOCK_SIZE {
            let block = &mut list.blocks[last_idx];
            block.postings.push(posting);
            block.max_doc_id = posting.doc_id;
            if posting_tf_norm > block.block_max_tf_norm {
                block.block_max_tf_norm = posting_tf_norm;
                block.block_max_bm25_score = posting_tf_norm;
            }
        } else {
            list.blocks.push(PostingBlock {
                max_doc_id: posting.doc_id,
                block_max_bm25_score: posting_tf_norm,
                block_max_tf_norm: posting_tf_norm,
                postings: vec![posting],
            });
        }
        return;
    }

    // General sorted insertion into the first block with max_doc_id >= doc_id.
    let b_idx = list
        .blocks
        .partition_point(|blk| blk.max_doc_id < posting.doc_id);
    let block = &mut list.blocks[b_idx];
    let pos = block
        .postings
        .partition_point(|p| p.doc_id < posting.doc_id);
    block.postings.insert(pos, posting);
    if posting_tf_norm > block.block_max_tf_norm {
        block.block_max_tf_norm = posting_tf_norm;
        block.block_max_bm25_score = posting_tf_norm;
    }

    // Split full block cleanly in half to preserve sorted block boundaries.
    if block.postings.len() > BLOCK_SIZE {
        let mid = block.postings.len() / 2;
        let right_postings = block.postings.split_off(mid);
        recompute_block_meta(block, doc_lengths, avg_ref, k1, b);
        let mut right_block = PostingBlock {
            max_doc_id: 0,
            block_max_bm25_score: 0.0,
            block_max_tf_norm: 0.0,
            postings: right_postings,
        };
        recompute_block_meta(&mut right_block, doc_lengths, avg_ref, k1, b);
        list.blocks.insert(b_idx + 1, right_block);
    }
}

fn remove_posting(
    list: &mut PostingList,
    doc_id: u64,
    doc_lengths: &HashMap<u64, u32>,
    avg_ref: f32,
    k1: f32,
    b: f32,
) -> bool {
    let b_idx = list.blocks.partition_point(|blk| blk.max_doc_id < doc_id);
    if b_idx >= list.blocks.len() {
        return false;
    }
    let block = &mut list.blocks[b_idx];
    let Ok(pos) = block.postings.binary_search_by_key(&doc_id, |p| p.doc_id) else {
        return false;
    };
    block.postings.remove(pos);
    let prev_max = block.block_max_tf_norm;
    if block.postings.is_empty() {
        list.blocks.remove(b_idx);
    } else {
        recompute_block_meta(block, doc_lengths, avg_ref, k1, b);
    }
    if prev_max >= list.list_max_tf_norm {
        list.recompute_list_max();
    }
    true
}
