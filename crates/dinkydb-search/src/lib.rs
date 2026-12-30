#![forbid(unsafe_code)]
//! Native hybrid search: RaBitQ 1-bit vector quantization, Vamana graph,
//! Block-Max WAND BM25, and Reciprocal Rank Fusion (RRF).

pub mod bm25;
pub mod rabitq;
pub mod vamana;

use std::collections::HashMap;

use dinkydb_core::Value;
use thiserror::Error;

pub use bm25::{
    tokenize, Bm25Index, Bm25SearchStats, Posting, PostingBlock, BLOCK_SIZE, DEFAULT_B, DEFAULT_K1,
};
pub use rabitq::{exact_cosine, exact_l2_sq, RaBitQCode, RaBitQCodebook, RotatedQuery};
pub use vamana::VamanaIndex;

/// Default Reciprocal Rank Fusion smoothing constant.
pub const DEFAULT_RRF_K: f32 = 60.0;

/// Default Vamana graph degree (`R`).
pub const DEFAULT_VAMANA_R: usize = 32;

/// Default Vamana greedy search beam width (`L`).
pub const DEFAULT_VAMANA_L: usize = 64;

/// Default Vamana occlusion pruning factor (`alpha`).
pub const DEFAULT_VAMANA_ALPHA: f32 = 1.2;

/// Default exact reranking multiplier for Vamana vector queries.
pub const DEFAULT_RERANK_FACTOR: usize = 8;

/// Errors returned by `dinkydb-search` operations.
#[derive(Debug, Error)]
pub enum SearchError {
    #[error("vector dimension mismatch: expected {expected}, got {got}")]
    DimensionMismatch { expected: usize, got: usize },
    #[error("invalid search parameter: {0}")]
    InvalidParameter(String),
    #[error("index serialization error: {0}")]
    Serialization(String),
    #[error("unsupported value type for search field: {0}")]
    UnsupportedValue(&'static str),
}

/// Scored document hit returned by vector, lexical, and hybrid searches.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ScoredDoc {
    pub doc_id: u64,
    pub score: f32,
}

/// Encodes an `f32` embedding slice as a little-endian [`Value::Blob`].
pub fn encode_vector_value(vec: &[f32]) -> Value {
    let mut bytes = Vec::with_capacity(vec.len() * 4);
    for &v in vec {
        bytes.extend_from_slice(&v.to_le_bytes());
    }
    Value::Blob(bytes)
}

/// Decodes a little-endian [`Value::Blob`] embedding into `Vec<f32>`.
pub fn decode_vector_value(value: &Value) -> Result<Vec<f32>, SearchError> {
    let Value::Blob(bytes) = value else {
        return Err(SearchError::UnsupportedValue("expected Blob for vector"));
    };
    if bytes.len() % 4 != 0 {
        return Err(SearchError::Serialization(
            "vector blob length is not a multiple of 4 bytes".into(),
        ));
    }
    let (chunks, _rem) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        out.push(f32::from_le_bytes(*chunk));
    }
    Ok(out)
}

/// Unified hybrid search engine combining [`VamanaIndex`] and [`Bm25Index`]
/// via Reciprocal Rank Fusion (`score = sum(1 / (rrf_k + rank))`, 1-based rank).
#[derive(Debug, Clone)]
pub struct HybridIndex {
    vamana: VamanaIndex,
    bm25: Bm25Index,
    rrf_k: f32,
    rerank_factor: usize,
}

impl HybridIndex {
    /// Creates a hybrid index with default Vamana (`R=32, L=64, alpha=1.2`),
    /// BM25 (`k1=1.2, b=0.75`), and RRF (`rrf_k=60.0`) parameters.
    pub fn new(dim: usize) -> Self {
        Self::with_config(
            dim,
            DEFAULT_VAMANA_R,
            DEFAULT_VAMANA_L,
            DEFAULT_VAMANA_ALPHA,
            DEFAULT_RRF_K,
        )
    }

    /// Creates a hybrid index with explicit graph and fusion parameters.
    pub fn with_config(
        dim: usize,
        max_degree_r: usize,
        search_list_l: usize,
        alpha: f32,
        rrf_k: f32,
    ) -> Self {
        Self {
            vamana: VamanaIndex::new(dim, max_degree_r, search_list_l, alpha),
            bm25: Bm25Index::new(),
            rrf_k: rrf_k.max(1.0),
            rerank_factor: DEFAULT_RERANK_FACTOR,
        }
    }

    /// Wraps pre-built [`VamanaIndex`] and [`Bm25Index`] instances.
    pub fn with_components(vamana: VamanaIndex, bm25: Bm25Index, rrf_k: f32) -> Self {
        Self {
            vamana,
            bm25,
            rrf_k: rrf_k.max(1.0),
            rerank_factor: DEFAULT_RERANK_FACTOR,
        }
    }

    /// Vector dimensionality of the underlying Vamana graph.
    #[inline]
    pub fn dim(&self) -> usize {
        self.vamana.dim()
    }

    /// Reciprocal Rank Fusion smoothing constant (`k`).
    #[inline]
    pub fn rrf_k(&self) -> f32 {
        self.rrf_k
    }

    /// Number of live indexed documents (based on the vector graph).
    #[inline]
    pub fn len(&self) -> usize {
        self.vamana.len()
    }

    /// Returns `true` when no documents are indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.vamana.is_empty()
    }

    /// Shared reference to the underlying [`VamanaIndex`].
    #[inline]
    pub fn vamana(&self) -> &VamanaIndex {
        &self.vamana
    }

    /// Shared reference to the underlying [`Bm25Index`].
    #[inline]
    pub fn bm25(&self) -> &Bm25Index {
        &self.bm25
    }

    /// Mutable reference to the underlying [`Bm25Index`].
    #[inline]
    pub fn bm25_mut(&mut self) -> &mut Bm25Index {
        &mut self.bm25
    }

    /// Indexes or replaces a document across both the vector graph and BM25 index.
    pub fn insert_doc(
        &mut self,
        doc_id: u64,
        text: &str,
        vector: &[f32],
    ) -> Result<(), SearchError> {
        // Validate and insert into Vamana first so BM25 never diverges on bad vectors.
        self.vamana.insert(doc_id, vector)?;
        self.bm25.index_doc(doc_id, text);
        Ok(())
    }

    /// Batch-indexes documents across both the Vamana vector graph (in parallel)
    /// and the BM25 full-text index.
    ///
    /// Validates and inserts vectors into Vamana first so BM25 never diverges on bad
    /// vectors. Passing `threads == 0` uses all available CPU cores.
    pub fn insert_docs_parallel(
        &mut self,
        docs: &[(u64, &str, &[f32])],
        threads: usize,
    ) -> Result<(), SearchError> {
        if docs.is_empty() {
            return Ok(());
        }
        let vec_docs: Vec<(u64, &[f32])> = docs
            .iter()
            .map(|&(doc_id, _, vector)| (doc_id, vector))
            .collect();
        self.vamana.insert_batch_parallel(&vec_docs, threads)?;
        for &(doc_id, text, _) in docs {
            self.bm25.index_doc(doc_id, text);
        }
        Ok(())
    }

    /// Indexes a document directly from `dinkydb_core::Value` fields.
    pub fn insert_doc_values(
        &mut self,
        doc_id: u64,
        text_val: &Value,
        vector_val: &Value,
    ) -> Result<(), SearchError> {
        let Value::Text(text) = text_val else {
            return Err(SearchError::UnsupportedValue("expected Text for document"));
        };
        let vector = decode_vector_value(vector_val)?;
        self.insert_doc(doc_id, text, &vector)
    }

    /// Deletes `doc_id` from both vector and full-text indexes.
    pub fn delete_doc(&mut self, doc_id: u64) -> bool {
        let v_del = self.vamana.delete(doc_id);
        let b_del = self.bm25.remove_doc(doc_id);
        v_del || b_del
    }

    /// Runs semantic vector search (exact L2² distance ascending).
    pub fn search_vector(&self, query: &[f32], k: usize) -> Result<Vec<ScoredDoc>, SearchError> {
        self.vamana.search(query, k, self.rerank_factor)
    }

    /// Runs lexical Block-Max WAND BM25 search (score descending).
    pub fn search_bm25(&self, query: &str, k: usize) -> Vec<ScoredDoc> {
        self.bm25.search_bm25(query, k)
    }

    /// Runs hybrid vector + BM25 search fused with Reciprocal Rank Fusion.
    ///
    /// Returns documents sorted descending by fused RRF score (`sum(1 / (rrf_k + rank))`).
    pub fn search_hybrid_rrf(
        &self,
        text_query: &str,
        vec_query: &[f32],
        k: usize,
    ) -> Result<Vec<ScoredDoc>, SearchError> {
        self.search_hybrid_rrf_with_k(text_query, vec_query, k, self.rrf_k, 4)
    }

    /// Runs hybrid RRF search with explicit smoothing constant and per-leg candidate factor.
    pub fn search_hybrid_rrf_with_k(
        &self,
        text_query: &str,
        vec_query: &[f32],
        k: usize,
        rrf_k: f32,
        candidate_factor: usize,
    ) -> Result<Vec<ScoredDoc>, SearchError> {
        if vec_query.len() != self.vamana.dim() {
            return Err(SearchError::DimensionMismatch {
                expected: self.vamana.dim(),
                got: vec_query.len(),
            });
        }
        if k == 0 {
            return Ok(Vec::new());
        }
        let smoothing = rrf_k.max(1.0);
        let cand_k = k.saturating_mul(candidate_factor.max(1)).max(50);

        let vec_hits = self.vamana.search(vec_query, cand_k, self.rerank_factor)?;
        let bm25_hits = self.bm25.search_bm25(text_query, cand_k);

        let mut fused: HashMap<u64, f32> = HashMap::with_capacity(vec_hits.len() + bm25_hits.len());
        for (idx, hit) in vec_hits.iter().enumerate() {
            let rank = (idx + 1) as f32;
            *fused.entry(hit.doc_id).or_insert(0.0) += 1.0 / (smoothing + rank);
        }
        for (idx, hit) in bm25_hits.iter().enumerate() {
            let rank = (idx + 1) as f32;
            *fused.entry(hit.doc_id).or_insert(0.0) += 1.0 / (smoothing + rank);
        }

        let mut out: Vec<ScoredDoc> = fused
            .into_iter()
            .map(|(doc_id, score)| ScoredDoc { doc_id, score })
            .collect();
        out.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        out.truncate(k);
        Ok(out)
    }
}
