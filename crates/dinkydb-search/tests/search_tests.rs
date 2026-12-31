use std::collections::{HashMap, HashSet};

use dinkydb_core::Value;
use dinkydb_math::SplitMix64;
use dinkydb_search::{
    decode_vector_value, encode_vector_value, exact_cosine, exact_l2_sq, tokenize, Bm25Index,
    HybridIndex, RaBitQCodebook, ScoredDoc, SearchError, VamanaIndex, BLOCK_SIZE, DEFAULT_B,
    DEFAULT_K1,
};

fn rand_signed(rng: &mut SplitMix64) -> f32 {
    (rng.next_f64() as f32) * 2.0 - 1.0
}

fn rand_normal_approx(rng: &mut SplitMix64) -> f32 {
    // Sum of 6 uniforms centered at 0 scaled to ~unit variance (fast, deterministic).
    let mut sum = 0.0_f32;
    for _ in 0..6 {
        sum += rng.next_f64() as f32;
    }
    (sum - 3.0) * std::f32::consts::SQRT_2
}

fn normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > f32::EPSILON {
        for x in v.iter_mut() {
            *x /= norm;
        }
    }
}

fn brute_force_bm25(
    docs: &[(u64, String)],
    query: &str,
    k: usize,
    skip_stopwords: bool,
) -> Vec<ScoredDoc> {
    if k == 0 || docs.is_empty() {
        return Vec::new();
    }
    let mut doc_lens = HashMap::with_capacity(docs.len());
    let mut term_freqs: HashMap<u64, HashMap<String, u32>> = HashMap::with_capacity(docs.len());
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut total_len = 0u64;

    for (doc_id, text) in docs {
        let toks = tokenize(text, skip_stopwords);
        total_len += toks.len() as u64;
        doc_lens.insert(*doc_id, toks.len() as u32);
        let mut counts: HashMap<String, u32> = HashMap::new();
        for tok in toks {
            *counts.entry(tok).or_insert(0) += 1;
        }
        for term in counts.keys() {
            *df.entry(term.clone()).or_insert(0) += 1;
        }
        term_freqs.insert(*doc_id, counts);
    }

    let n = docs.len() as f32;
    let avgdl = (total_len as f32 / n).max(1.0);
    let q_toks = tokenize(query, skip_stopwords);

    let mut q_counts: HashMap<String, u32> = HashMap::new();
    for tok in q_toks {
        *q_counts.entry(tok).or_insert(0) += 1;
    }

    let mut scored = Vec::new();
    for (doc_id, _) in docs {
        let freqs = &term_freqs[doc_id];
        let dl = doc_lens[doc_id] as f32;
        let mut total = 0.0_f32;
        let mut matched = false;
        for (term, q_tf) in &q_counts {
            if let Some(&tf) = freqs.get(term) {
                matched = true;
                let doc_freq = df[term] as f32;
                let term_idf = (1.0 + (n - doc_freq + 0.5) / (doc_freq + 0.5)).ln();
                let tf_f = tf as f32;
                let denom = tf_f + DEFAULT_K1 * (1.0 - DEFAULT_B + DEFAULT_B * dl / avgdl);
                total += (*q_tf as f32) * term_idf * (tf_f * (DEFAULT_K1 + 1.0)) / denom;
            }
        }
        if matched {
            scored.push(ScoredDoc {
                doc_id: *doc_id,
                score: total,
            });
        }
    }

    scored.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.doc_id.cmp(&b.doc_id))
    });
    scored.truncate(k);
    scored
}

#[test]
fn rabitq_rotation_preserves_geometry_and_estimates_are_unbiased() {
    let mut rng = SplitMix64::new(0xC0DE_1234);
    for dim in [37usize, 64, 100] {
        let cb = RaBitQCodebook::new(dim, 0x9999);
        let a: Vec<f32> = (0..dim).map(|_| rand_normal_approx(&mut rng)).collect();
        let b: Vec<f32> = (0..dim).map(|_| rand_normal_approx(&mut rng)).collect();

        let ra = cb.rotate(&a);
        let rb = cb.rotate(&b);
        assert_eq!(ra.len(), dim.next_power_of_two());

        let exact_na = a.iter().map(|x| x * x).sum::<f32>().sqrt();
        let rot_na = ra.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!(
            (exact_na - rot_na).abs() < 1e-3,
            "norm drift: {exact_na} vs {rot_na}"
        );

        let exact_dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
        let rot_dot: f32 = ra.iter().zip(rb.iter()).map(|(x, y)| x * y).sum();
        assert!(
            (exact_dot - rot_dot).abs() < 1e-2,
            "dot drift: {exact_dot} vs {rot_dot}"
        );

        // Zero vector quantizes cleanly without NaN.
        let zero_code = cb.quantize(&vec![0.0_f32; dim]);
        assert_eq!(zero_code.norm, 0.0);
        assert_eq!(zero_code.dot_q_bar, 0.0);
    }

    // Check low bias of RaBitQ popcount cosine & L2^2 estimators across 500 pairs.
    let dim = 64;
    let cb = RaBitQCodebook::new(dim, 0xABCD_EF01);
    let mut cos_bias_sum = 0.0_f64;
    let mut l2_bias_sum = 0.0_f64;
    let pairs = 500usize;
    for _ in 0..pairs {
        let mut q: Vec<f32> = (0..dim).map(|_| rand_normal_approx(&mut rng)).collect();
        let mut x: Vec<f32> = (0..dim).map(|_| rand_normal_approx(&mut rng)).collect();
        // Mix q into x to test correlated vectors as well as orthogonal ones.
        for i in 0..dim {
            x[i] = 0.6 * q[i] + 0.8 * x[i];
        }
        normalize(&mut q);
        normalize(&mut x);

        let q_rot = cb.prepare_query(&q).unwrap();
        let code = cb.quantize(&x);
        assert_eq!(code.bits.len(), 1);

        let est_cos = cb.approx_cosine(&q_rot, &code);
        let true_cos = exact_cosine(&q, &x);
        cos_bias_sum += (est_cos - true_cos) as f64;

        let est_l2 = cb.approx_l2_sq(&q_rot, &code);
        let true_l2 = exact_l2_sq(&q, &x);
        l2_bias_sum += (est_l2 - true_l2) as f64;
    }

    let mean_cos_bias = cos_bias_sum / pairs as f64;
    let mean_l2_bias = l2_bias_sum / pairs as f64;
    assert!(
        mean_cos_bias.abs() < 0.03,
        "RaBitQ cosine estimator bias too large: {mean_cos_bias:.4}"
    );
    assert!(
        mean_l2_bias.abs() < 0.06,
        "RaBitQ L2^2 estimator bias too large: {mean_l2_bias:.4}"
    );
}

#[test]
fn vamana_rabitq_hits_high_recall_and_roundtrips_bytes() {
    let dim = 64;
    let n_docs = 1_500usize;
    let n_clusters = 15usize;
    let n_queries = 50usize;
    let k = 10usize;
    let mut rng = SplitMix64::new(0x4242_7777);

    // Generate 15 well-formed Gaussian clusters on the unit sphere (L2 ranking == cosine ranking).
    let centers: Vec<Vec<f32>> = (0..n_clusters)
        .map(|_| {
            let mut c: Vec<f32> = (0..dim).map(|_| rand_normal_approx(&mut rng)).collect();
            normalize(&mut c);
            c
        })
        .collect();

    let mut vectors: Vec<(u64, Vec<f32>)> = Vec::with_capacity(n_docs);
    let mut index = VamanaIndex::new(dim, 32, 64, 1.2);

    for i in 0..n_docs {
        let center = &centers[i % n_clusters];
        let mut v: Vec<f32> = center
            .iter()
            .map(|&c| c + 0.12 * rand_normal_approx(&mut rng))
            .collect();
        normalize(&mut v);
        let doc_id = (i as u64) + 1;
        index.insert(doc_id, &v).unwrap();
        vectors.push((doc_id, v));
    }
    index.recompute_medoid();

    // Measure recall@10 across 50 in-distribution cluster queries.
    let mut hits_rf4 = 0usize;
    let mut hits_rf8 = 0usize;
    let mut queries = Vec::with_capacity(n_queries);
    for q_idx in 0..n_queries {
        let center = &centers[q_idx % n_clusters];
        let mut q: Vec<f32> = center
            .iter()
            .map(|&c| c + 0.12 * rand_normal_approx(&mut rng))
            .collect();
        normalize(&mut q);

        let mut truth: Vec<ScoredDoc> = vectors
            .iter()
            .map(|(doc_id, v)| ScoredDoc {
                doc_id: *doc_id,
                score: exact_l2_sq(&q, v),
            })
            .collect();
        truth.sort_by(|a, b| {
            a.score
                .total_cmp(&b.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        let true_top: HashSet<u64> = truth.iter().take(k).map(|d| d.doc_id).collect();

        let approx_rf4 = index.search(&q, k, 4).unwrap();
        hits_rf4 += approx_rf4
            .iter()
            .filter(|d| true_top.contains(&d.doc_id))
            .count();

        let approx_top = index.search(&q, k, 8).unwrap();
        assert_eq!(approx_top.len(), k);
        for w in approx_top.windows(2) {
            assert!(
                w[0].score <= w[1].score,
                "results must be sorted ascending by L2^2"
            );
        }
        hits_rf8 += approx_top
            .iter()
            .filter(|d| true_top.contains(&d.doc_id))
            .count();
        queries.push((q, approx_top));
    }

    let recall_rf4 = hits_rf4 as f64 / (n_queries * k) as f64;
    let recall = hits_rf8 as f64 / (n_queries * k) as f64;
    println!(
        "Vamana+RaBitQ recall@{k} over {n_docs} {dim}-dim clustered vectors: rf=4 -> {:.2}%, rf=8 -> {:.2}%",
        recall_rf4 * 100.0,
        recall * 100.0
    );
    assert!(
        recall >= 0.92,
        "expected recall@10 >= 92% (rf=8), got {:.2}%",
        recall * 100.0
    );

    // Persistence roundtrip produces identical top-k hits and distances.
    let bytes = index.to_bytes();
    let restored = VamanaIndex::from_bytes(&bytes).unwrap();
    assert_eq!(restored.len(), n_docs);
    assert_eq!(restored.dim(), dim);

    for (q, expected) in &queries {
        let got = restored.search(q, k, 8).unwrap();
        assert_eq!(&got, expected);
    }

    // Corrupt buffers fail cleanly instead of panicking.
    assert!(matches!(
        VamanaIndex::from_bytes(&bytes[..10]),
        Err(SearchError::Serialization(_))
    ));
    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        VamanaIndex::from_bytes(&bad_magic),
        Err(SearchError::Serialization(_))
    ));
}

#[test]
fn vamana_delete_tombstones_and_compaction() {
    let dim = 16;
    let mut rng = SplitMix64::new(0x1111_2222);
    let mut index = VamanaIndex::new(dim, 16, 32, 1.2);

    for id in 0..150u64 {
        let v: Vec<f32> = (0..dim).map(|_| rand_signed(&mut rng)).collect();
        index.insert(id, &v).unwrap();
    }
    assert_eq!(index.len(), 150);

    // Delete 80 docs -> triggers lazy compaction automatically at delete #64 (64 >= 64, 64*2 >= 86).
    for id in 0..80u64 {
        assert!(index.delete(id));
    }
    assert!(!index.delete(999_999));
    assert_eq!(index.len(), 70);
    assert!(index.tombstone_count() < 64);
    index.compact();
    assert_eq!(index.tombstone_count(), 0);

    let q: Vec<f32> = (0..dim).map(|_| rand_signed(&mut rng)).collect();
    let hits = index.search(&q, 10, 4).unwrap();
    assert_eq!(hits.len(), 10);
    for h in hits {
        assert!(
            h.doc_id >= 80,
            "deleted doc {} surfaced after compaction",
            h.doc_id
        );
    }

    // Replace existing doc_id updates vector cleanly without inflating len.
    let target = vec![0.25_f32; dim];
    index.insert(100, &target).unwrap();
    assert_eq!(index.len(), 70);
    let exact_hit = index.search(&target, 1, 4).unwrap();
    assert_eq!(exact_hit[0].doc_id, 100);
    assert!(exact_hit[0].score < 1e-6);
}

#[test]
fn bm25_block_max_wand_matches_brute_force_and_skips_blocks() {
    let n_docs = 2_000usize;
    let mut rng = SplitMix64::new(0xBEEF_CAFE);

    // Skewed vocabulary with hot common terms (31+ full blocks of 64) and rare signal terms.
    let common_vocab = [
        "database", "storage", "engine", "query", "index", "cache", "page", "table", "row",
        "column", "memory", "disk", "node", "commit", "write", "read", "sync", "block",
    ];
    let topic_vocab = [
        "vector",
        "hybrid",
        "quantize",
        "bitmap",
        "bloom",
        "raft",
        "consensus",
        "snapshot",
        "merkle",
        "cipher",
        "socket",
        "stream",
        "ledger",
        "shard",
        "replica",
        "compaction",
        "wal",
        "btree",
        "cursor",
        "planner",
        "parser",
        "lexer",
        "schema",
        "tuple",
    ];
    let rare_vocab = [
        "aurora", "cobalt", "quartz", "zephyr", "basalt", "obsidian", "saffron", "titanium",
    ];

    let mut docs = Vec::with_capacity(n_docs);
    let mut idx = Bm25Index::new();

    for i in 0..n_docs {
        let mut words = Vec::with_capacity(40);
        let len = 18 + rng.next_usize(38);
        for _ in 0..len {
            let roll = rng.next_usize(100);
            let w = if roll < 65 {
                common_vocab[rng.next_usize(common_vocab.len())]
            } else if roll < 97 {
                topic_vocab[rng.next_usize(topic_vocab.len())]
            } else {
                rare_vocab[rng.next_usize(rare_vocab.len())]
            };
            words.push(w);
        }
        // Inject a small number of high-TF champion docs so block-max WAND skips aggressively.
        if i % 400 == 17 {
            for _ in 0..6 {
                words.push("aurora");
                words.push("vector");
            }
        }
        if i % 350 == 91 {
            for _ in 0..5 {
                words.push("database");
                words.push("merkle");
            }
        }
        let text = words.join(" ");
        let doc_id = (i as u64) + 1;
        idx.index_doc(doc_id, &text);
        docs.push((doc_id, text));
    }
    idx.refresh_block_scores();

    assert!(idx.block_count_for_term("database") >= 10);
    let summaries = idx.term_block_summaries("database");
    assert!(summaries.iter().all(|(_, _, len)| *len <= BLOCK_SIZE));

    let queries = [
        ("database query index aurora", 10usize),
        ("storage engine vector hybrid", 10),
        ("cache page block merkle", 5),
        ("database database query", 10), // duplicate query term
        ("zephyr", 8),                   // single rare term
        ("database", 10),                // single dense term
        ("nonexistentterm", 10),         // empty result
        ("table row commit snapshot", 25),
    ];

    let mut total_blocks = 0usize;
    let mut total_skipped = 0usize;

    for (query, k) in queries {
        let expected = brute_force_bm25(&docs, query, k, false);
        let (actual, stats) = idx.search_bm25_with_stats(query, k);
        assert_eq!(
            actual.len(),
            expected.len(),
            "len mismatch for query '{query}'"
        );
        for (rank, (a, e)) in actual.iter().zip(expected.iter()).enumerate() {
            assert_eq!(
                a.doc_id, e.doc_id,
                "rank {rank} doc_id mismatch for query '{query}': got {}, expected {}",
                a.doc_id, e.doc_id
            );
            assert!(
                (a.score - e.score).abs() < 1e-4,
                "rank {rank} score mismatch for query '{query}': got {}, expected {}",
                a.score,
                e.score
            );
        }
        if query == "database query index aurora" {
            assert!(
                stats.blocks_skipped > 0,
                "expected Block-Max WAND to skip blocks on '{query}'"
            );
        }
        total_blocks += stats.total_query_blocks;
        total_skipped += stats.blocks_skipped;
    }

    let skip_ratio = total_skipped as f64 / total_blocks.max(1) as f64;
    println!(
        "BM25 Block-Max WAND across {n_docs} docs: skipped {total_skipped}/{total_blocks} blocks ({:.2}%)",
        skip_ratio * 100.0
    );
    assert!(
        skip_ratio > 0.25,
        "expected meaningful block skipping, got {:.2}%",
        skip_ratio * 100.0
    );

    // Incremental remove + out-of-order re-insert stays 100% exact against brute force.
    for doc_id in [1u64, 17, 417, 817, 1217, 999] {
        assert!(idx.remove_doc(doc_id));
        docs.retain(|(id, _)| *id != doc_id);
    }
    let new_doc = (
        50u64,
        "Aurora vector database index engine quartz".to_string(),
    );
    idx.index_doc(new_doc.0, &new_doc.1);
    docs.retain(|(id, _)| *id != new_doc.0);
    docs.push(new_doc);

    let after_expected = brute_force_bm25(&docs, "database query aurora vector", 10, false);
    let after_actual = idx.search_bm25("database query aurora vector", 10);
    let exp_ids: Vec<u64> = after_expected.iter().map(|d| d.doc_id).collect();
    let act_ids: Vec<u64> = after_actual.iter().map(|d| d.doc_id).collect();
    assert_eq!(
        act_ids, exp_ids,
        "mismatch after incremental delete/replace"
    );
}

#[test]
fn bm25_tokenizer_handles_unicode_and_optional_stopwords() {
    let raw = tokenize("The Café-DB engine, v0.3! And the query.", false);
    assert_eq!(
        raw,
        vec!["the", "café", "db", "engine", "v0", "3", "and", "the", "query"]
    );

    let filtered = tokenize("The Café-DB engine is in the cache.", true);
    assert_eq!(filtered, vec!["café", "db", "engine", "cache"]);

    let mut idx = Bm25Index::with_options(1.2, 0.75, true);
    idx.index_doc(1, "The quick brown fox");
    idx.index_doc(2, "A slow red fox");
    assert!(idx.search_bm25("the and of", 5).is_empty());
    let hits = idx.search_bm25("the FOX", 5);
    assert_eq!(hits.len(), 2);
}

#[test]
fn hybrid_rrf_promotes_dual_matches_and_respects_deletes() {
    let dim = 8;
    let mut hybrid = HybridIndex::new(dim);

    // Query will match vector ~ [1,0,0,...] AND text "rust embedded storage".
    let query_vec = vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];

    // Doc 1: strong lexical match only (opposite vector so it ranks behind fillers in vector search).
    hybrid
        .insert_doc(
            1,
            "rust rust embedded storage storage",
            &[-1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        )
        .unwrap();
    // Doc 2: exact vector match only (unrelated text).
    hybrid
        .insert_doc(
            2,
            "gardening tomatoes compost soil",
            &[1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],
        )
        .unwrap();
    // Doc 3: strong BOTH semantic vector & lexical keywords (2nd in each modality -> #1 in RRF!).
    let mut both_vec = vec![0.98, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    normalize(&mut both_vec);
    hybrid
        .insert_doc_values(
            3,
            &Value::Text("rust embedded storage acid notes".into()),
            &encode_vector_value(&both_vec),
        )
        .unwrap();

    // Verify Value blob helper roundtrip.
    assert_eq!(
        decode_vector_value(&encode_vector_value(&both_vec)).unwrap(),
        both_vec
    );
    assert!(matches!(
        decode_vector_value(&Value::Int(7)),
        Err(SearchError::UnsupportedValue(_))
    ));

    // Add filler docs so rankings diverge cleanly.
    for id in 4..24u64 {
        let mut v = vec![0.0; dim];
        v[(id as usize) % dim] = 1.0;
        hybrid
            .insert_doc(id, "unrelated filler document text", &v)
            .unwrap();
    }

    let vec_hits = hybrid.search_vector(&query_vec, 3).unwrap();
    assert_eq!(vec_hits[0].doc_id, 2);

    let text_hits = hybrid.search_bm25("rust embedded storage", 3);
    assert_eq!(text_hits[0].doc_id, 1);

    // Dual-match doc 3 must win fused RRF top-1!
    let rrf_hits = hybrid
        .search_hybrid_rrf("rust embedded storage", &query_vec, 5)
        .unwrap();
    assert_eq!(rrf_hits[0].doc_id, 3);
    assert!(rrf_hits[0].score > rrf_hits[1].score);

    // Deleting doc 3 removes it from all three search paths.
    assert!(hybrid.delete_doc(3));
    assert!(!hybrid.delete_doc(3));
    assert!(!hybrid
        .search_vector(&query_vec, 10)
        .unwrap()
        .iter()
        .any(|d| d.doc_id == 3));
    assert!(!hybrid
        .search_bm25("rust embedded storage", 10)
        .iter()
        .any(|d| d.doc_id == 3));
    assert!(!hybrid
        .search_hybrid_rrf("rust embedded storage", &query_vec, 10)
        .unwrap()
        .iter()
        .any(|d| d.doc_id == 3));
}

#[test]
fn vamana_parallel_batch_recall_speed_and_persistence() {
    use std::time::Instant;

    let dim = 64;
    let n_docs = 1_500usize;
    let n_clusters = 15usize;
    let n_queries = 50usize;
    let k = 10usize;
    let mut rng = SplitMix64::new(0x4242_7777);

    let centers: Vec<Vec<f32>> = (0..n_clusters)
        .map(|_| {
            let mut c: Vec<f32> = (0..dim).map(|_| rand_normal_approx(&mut rng)).collect();
            normalize(&mut c);
            c
        })
        .collect();

    let mut vectors: Vec<(u64, Vec<f32>)> = Vec::with_capacity(n_docs);
    for i in 0..n_docs {
        let center = &centers[i % n_clusters];
        let mut v: Vec<f32> = center
            .iter()
            .map(|&c| c + 0.12 * rand_normal_approx(&mut rng))
            .collect();
        normalize(&mut v);
        vectors.push(((i as u64) + 1, v));
    }

    let mut queries = Vec::with_capacity(n_queries);
    let mut truths = Vec::with_capacity(n_queries);
    for q_idx in 0..n_queries {
        let center = &centers[q_idx % n_clusters];
        let mut q: Vec<f32> = center
            .iter()
            .map(|&c| c + 0.12 * rand_normal_approx(&mut rng))
            .collect();
        normalize(&mut q);
        let mut truth: Vec<ScoredDoc> = vectors
            .iter()
            .map(|(doc_id, v)| ScoredDoc {
                doc_id: *doc_id,
                score: exact_l2_sq(&q, v),
            })
            .collect();
        truth.sort_by(|a, b| {
            a.score
                .total_cmp(&b.score)
                .then_with(|| a.doc_id.cmp(&b.doc_id))
        });
        truths.push(
            truth
                .iter()
                .take(k)
                .map(|d| d.doc_id)
                .collect::<HashSet<u64>>(),
        );
        queries.push(q);
    }

    // Sequential baseline (now using epoch scratch + unrolled L2^2).
    let t_seq = Instant::now();
    let mut seq_index = VamanaIndex::new(dim, 32, 64, 1.2);
    for (doc_id, v) in &vectors {
        seq_index.insert(*doc_id, v).unwrap();
    }
    seq_index.recompute_medoid();
    let seq_ms = t_seq.elapsed().as_secs_f64() * 1000.0;

    // Parallel batch build with 4 threads.
    let refs: Vec<(u64, &[f32])> = vectors.iter().map(|(id, v)| (*id, v.as_slice())).collect();
    let t_par = Instant::now();
    let mut par_index = VamanaIndex::new(dim, 32, 64, 1.2);
    par_index.insert_batch_parallel(&refs, 4).unwrap();
    let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;

    // Parallel batch build with owned helper and threads=0 (auto-detect cores).
    let t_auto = Instant::now();
    let mut auto_index = VamanaIndex::new(dim, 32, 64, 1.2);
    auto_index.insert_batch_parallel_owned(&vectors, 0).unwrap();
    let auto_ms = t_auto.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(par_index.len(), n_docs);
    assert_eq!(auto_index.len(), n_docs);

    let mut par_hits_rf4 = 0usize;
    let mut par_hits_rf8 = 0usize;
    let mut seq_hits_rf8 = 0usize;
    let mut expected_par_results = Vec::with_capacity(n_queries);

    for (q, true_top) in queries.iter().zip(truths.iter()) {
        let s8 = seq_index.search(q, k, 8).unwrap();
        seq_hits_rf8 += s8.iter().filter(|d| true_top.contains(&d.doc_id)).count();

        let p4 = par_index.search(q, k, 4).unwrap();
        par_hits_rf4 += p4.iter().filter(|d| true_top.contains(&d.doc_id)).count();

        let p8 = par_index.search(q, k, 8).unwrap();
        assert_eq!(p8.len(), k);
        par_hits_rf8 += p8.iter().filter(|d| true_top.contains(&d.doc_id)).count();
        expected_par_results.push(p8);
    }

    let par_recall_rf4 = par_hits_rf4 as f64 / (n_queries * k) as f64;
    let par_recall_rf8 = par_hits_rf8 as f64 / (n_queries * k) as f64;
    let seq_recall_rf8 = seq_hits_rf8 as f64 / (n_queries * k) as f64;

    println!(
        "Vamana build ({n_docs} x {dim}-dim, R=32, L=64, alpha=1.2): seq={seq_ms:.2}ms (r@10={:.2}%), par(4)={par_ms:.2}ms (r@10 rf4={:.2}%, rf8={:.2}%), par(auto)={auto_ms:.2}ms",
        seq_recall_rf8 * 100.0,
        par_recall_rf4 * 100.0,
        par_recall_rf8 * 100.0,
    );

    assert!(
        par_recall_rf8 >= 0.98,
        "expected parallel recall@10 >= 98% (rf=8), got {:.2}%",
        par_recall_rf8 * 100.0
    );

    // Persistence roundtrip produces identical top-k hits and distances.
    let bytes = par_index.to_bytes();
    let restored = VamanaIndex::from_bytes(&bytes).unwrap();
    assert_eq!(restored.len(), n_docs);
    for (q, expected) in queries.iter().zip(expected_par_results.iter()) {
        assert_eq!(&restored.search(q, k, 8).unwrap(), expected);
    }

    // Delete + compact preserves live results and clears tombstones.
    for id in 1..=80u64 {
        assert!(par_index.delete(id));
    }
    par_index.compact();
    assert_eq!(par_index.len(), n_docs - 80);
    assert_eq!(par_index.tombstone_count(), 0);
    for q in &queries[..5] {
        let hits = par_index.search(q, k, 8).unwrap();
        assert_eq!(hits.len(), k);
        assert!(hits.iter().all(|h| h.doc_id > 80));
    }
}

#[test]
fn vamana_and_hybrid_parallel_duplicates_and_errors() {
    let dim = 8;
    let mut index = VamanaIndex::new(dim, 8, 16, 1.2);

    // Seed initial docs; doc 2 will be replaced by a parallel batch.
    let mut old_v = vec![-1.0_f32; dim];
    normalize(&mut old_v);
    let mut new_v = vec![1.0_f32; dim];
    normalize(&mut new_v);
    let filler: Vec<Vec<f32>> = (0..40)
        .map(|i| {
            let mut v = vec![0.0_f32; dim];
            v[i % dim] = 1.0;
            v[(i + 1) % dim] = (i as f32) * 0.02;
            normalize(&mut v);
            v
        })
        .collect();
    index.insert(2, &old_v).unwrap();
    assert_eq!(index.len(), 1);

    // Atomic error on dimension mismatch: index state stays untouched.
    let bad_dim = vec![0.0_f32; dim + 1];
    let err = index.insert_batch_parallel(&[(10, new_v.as_slice()), (11, bad_dim.as_slice())], 4);
    assert!(matches!(
        err,
        Err(SearchError::DimensionMismatch {
            expected: 8,
            got: 9
        })
    ));
    assert_eq!(index.len(), 1);
    assert!(!index.contains_doc(10));

    // Atomic error on NaN coordinate.
    let mut bad_nan = vec![0.0_f32; dim];
    bad_nan[3] = f32::NAN;
    let err_nan =
        index.insert_batch_parallel(&[(10, new_v.as_slice()), (12, bad_nan.as_slice())], 4);
    assert!(matches!(err_nan, Err(SearchError::InvalidParameter(_))));
    assert_eq!(index.len(), 1);

    // Intra-batch duplicates keep the last occurrence, and existing doc 2 is replaced cleanly.
    let mut batch: Vec<(u64, &[f32])> = Vec::with_capacity(43);
    batch.push((2, old_v.as_slice()));
    batch.push((2, new_v.as_slice()));
    for (i, fv) in filler.iter().enumerate() {
        batch.push((100 + i as u64, fv.as_slice()));
    }
    batch.push((100, old_v.as_slice())); // duplicate doc_id 100 replaces filler[0]

    index.insert_batch_parallel(&batch, 4).unwrap();
    assert_eq!(index.len(), 41); // doc 2 + docs 100..140
    let hit_new = index.search(&new_v, 1, 4).unwrap();
    assert_eq!(hit_new[0].doc_id, 2);
    assert!(hit_new[0].score < 1e-6);

    let hit_old = index.search(&old_v, 1, 4).unwrap();
    assert_eq!(hit_old[0].doc_id, 100);
    assert!(hit_old[0].score < 1e-6);

    // HybridIndex::insert_docs_parallel keeps Vamana & BM25 in sync and fails atomically.
    let mut hybrid = HybridIndex::new(dim);
    let q_vec = vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let bad_hybrid = hybrid.insert_docs_parallel(
        &[
            (1, "alpha beta", q_vec.as_slice()),
            (2, "gamma delta", bad_dim.as_slice()),
        ],
        4,
    );
    assert!(matches!(
        bad_hybrid,
        Err(SearchError::DimensionMismatch { .. })
    ));
    assert_eq!(hybrid.len(), 0);
    assert!(hybrid.search_bm25("alpha", 5).is_empty());

    let mut both_vec = vec![0.98, 0.15, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    normalize(&mut both_vec);
    let opp_vec = vec![-1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let mut hybrid_docs: Vec<(u64, &str, &[f32])> = vec![
        (1, "rust rust embedded storage storage", opp_vec.as_slice()),
        (2, "gardening tomatoes compost soil", q_vec.as_slice()),
        (3, "rust embedded storage acid notes", both_vec.as_slice()),
    ];
    let mut extra_vecs: Vec<Vec<f32>> = Vec::with_capacity(60);
    for i in 0..60usize {
        let mut v = vec![0.0_f32; dim];
        v[i % dim] = 1.0;
        if i % dim == 0 {
            v[1] = 0.5;
            normalize(&mut v);
        }
        extra_vecs.push(v);
    }
    for (i, ev) in extra_vecs.iter().enumerate() {
        hybrid_docs.push((
            4 + i as u64,
            "unrelated filler document text",
            ev.as_slice(),
        ));
    }
    hybrid.insert_docs_parallel(&hybrid_docs, 4).unwrap();
    assert_eq!(hybrid.len(), 63);
    assert_eq!(hybrid.search_vector(&q_vec, 1).unwrap()[0].doc_id, 2);
    assert_eq!(hybrid.search_bm25("rust embedded storage", 1)[0].doc_id, 1);
    assert_eq!(
        hybrid
            .search_hybrid_rrf("rust embedded storage", &q_vec, 5)
            .unwrap()[0]
            .doc_id,
        3
    );
}
