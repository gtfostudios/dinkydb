//! Live `v0.3.0` Feature Suite Benchmark on ARM64 Cortex-A76 (`--release`):
//! 1. Native Hybrid Search (`RaBitQ` 1-bit + `Vamana` graph + `Block-Max WAND` BM25 + `RRF`)
//! 2. Auto-Shredded Subcolumnar JSONB (`dinkydb-json-tape` + `dinkydb_codec::columnar`)
//! 3. BLAKE3 Prolly Tree `O(diff)` Sync + XChaCha20-Poly1305 AEAD Encryption (`gtfo-sec`)
//! 4. 5,000-Box 2D Spatial R-Tree Overlap & Branch-and-Bound k-NN

#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use dinkydb::{
    encode_row, encode_u64_key, open_best_io, BBox, ChunkStore, Database, DinkyConfig,
    DurabilityMode, EncryptedStorageIo, HybridIndex, NamedProfile, PosixFileIo, ProllyTree,
    RTreeIndex, ShredConfig, ShreddedJsonColumn, StorageIo, Value, DEFAULT_PAGE_SIZE,
};
use dinkydb_math::SplitMix64;

fn main() {
    println!("=== dinkydb v0.3.1 Next-Gen Feature Suite Benchmark (ARM64 --release) ===\n");

    // 1. Hybrid Search: 1,500 docs (64-dim vectors + realistic text, parallel Vamana builder)
    let dim = 64usize;
    let n_docs = 1_500usize;
    let mut rng = SplitMix64::new(0x5345_4152);
    let mut hybrid = HybridIndex::new(dim);
    let topics = [
        "network firewall dns resolver cache latency",
        "database storage btree wal mvcc snapshot",
        "rust async io uring zero copy memory",
        "vector quantization graph search bm25 ranking",
        "audio radio stream broadcast filter eq",
    ];
    let mut queries = Vec::new();
    let mut doc_payloads: Vec<(u64, String, Vec<f32>)> = Vec::with_capacity(n_docs);
    for i in 0..n_docs {
        let cluster = i % topics.len();
        let mut v = vec![0.0f32; dim];
        for (d, slot) in v.iter_mut().enumerate() {
            let center = if (d % topics.len()) == cluster {
                1.0
            } else {
                0.0
            };
            let noise = ((rng.next_u64() % 1000) as f32 / 1000.0 - 0.5) * 0.35;
            *slot = center + noise;
        }
        let text = format!("doc {i} {} node_{}", topics[cluster], i % 40);
        if i < 20 {
            queries.push((topics[cluster], v.clone()));
        }
        doc_payloads.push((i as u64, text, v));
    }
    let doc_refs: Vec<(u64, &str, &[f32])> = doc_payloads
        .iter()
        .map(|(id, text, vec)| (*id, text.as_str(), vec.as_slice()))
        .collect();
    let t_idx = Instant::now();
    hybrid.insert_docs_parallel(&doc_refs, 0).unwrap();
    let idx_ms = t_idx.elapsed().as_secs_f64() * 1000.0;

    let t_vec = Instant::now();
    for (_, qv) in &queries {
        let res = hybrid.search_vector(qv, 10).unwrap();
        assert_eq!(res.len(), 10);
    }
    let vec_us = (t_vec.elapsed().as_secs_f64() * 1e6) / queries.len() as f64;

    let t_bm25 = Instant::now();
    let mut total_skipped = 0usize;
    let mut total_blocks = 0usize;
    for (qt, _) in &queries {
        let (res, stats) = hybrid.bm25().search_bm25_with_stats(qt, 10);
        assert_eq!(res.len(), 10);
        total_skipped += stats.blocks_skipped;
        total_blocks += stats.total_query_blocks;
    }
    let bm25_us = (t_bm25.elapsed().as_secs_f64() * 1e6) / queries.len() as f64;

    let t_rrf = Instant::now();
    for (qt, qv) in &queries {
        let res = hybrid.search_hybrid_rrf(qt, qv, 10).unwrap();
        assert_eq!(res.len(), 10);
    }
    let rrf_us = (t_rrf.elapsed().as_secs_f64() * 1e6) / queries.len() as f64;

    println!("=== S1: NATIVE HYBRID SEARCH ({n_docs} docs, {dim}-dim RaBitQ+Vamana + Block-Max WAND) ===");
    println!("  Build ({n_docs} docs):    {idx_ms:7.2} ms");
    println!("  Vector top-10 (RaBitQ): {vec_us:7.1} us/query");
    println!(
        "  BM25 top-10 (BMW):      {bm25_us:7.1} us/query (blocks skipped: {total_skipped}/{total_blocks} = {:.1}%)",
        if total_blocks > 0 { 100.0 * total_skipped as f64 / total_blocks as f64 } else { 0.0 }
    );
    println!("  Hybrid RRF top-10:      {rrf_us:7.1} us/query\n");

    // 2. Auto-Shredded JSONB (10,000 telemetry docs)
    let n_json = 10_000usize;
    let docs_owned: Vec<String> = (0..n_json)
        .map(|i| {
            let plan = match i % 4 {
                0 => "enterprise",
                1 => "pro",
                2 => "starter",
                _ => "free",
            };
            let status = if i % 10 == 0 { 500 } else { 200 };
            let ms = ((120 + (i % 400) * 5) as f64) / 100.0;
            let host = format!("edge-{:03}.service.net", i % 64);
            format!(
                r#"{{"id":{i},"user":{{"plan":"{plan}","active":{}}},"http":{{"status":{status},"latency_ms":{ms:.2},"host":"{host}"}}}}"#,
                i % 3 != 0
            )
        })
        .collect();
    let doc_refs: Vec<&str> = docs_owned.iter().map(String::as_str).collect();

    let t_shred = Instant::now();
    let col = ShreddedJsonColumn::from_json_docs(&doc_refs, ShredConfig::default()).unwrap();
    let shred_ms = t_shred.elapsed().as_secs_f64() * 1000.0;

    let t_eq = Instant::now();
    let eq_hits = col.filter_path_eq_text("user.plan", "enterprise");
    let eq_us = t_eq.elapsed().as_secs_f64() * 1e6;

    let t_rng = Instant::now();
    let rng_hits = col.filter_path_range_i64("http.status", 500, 599);
    let rng_us = t_rng.elapsed().as_secs_f64() * 1e6;

    let t_like = Instant::now();
    let like_hits = col.filter_path_like_text("http.host", "%edge-01%");
    let like_us = t_like.elapsed().as_secs_f64() * 1e6;

    let t_cont = Instant::now();
    let cont_hits = col
        .filter_contains(r#"{"user":{"plan":"enterprise"},"http":{"status":500}}"#)
        .unwrap();
    let cont_us = t_cont.elapsed().as_secs_f64() * 1e6;

    println!("=== S2: AUTO-SHREDDED JSONB (10,000 docs via dinkydb-json-tape + dinkydb_codec::columnar) ===");
    println!(
        "  Footprint: {} B raw -> {} B shredded ({:.2}x smaller, {} promoted subcolumns) | build={shred_ms:.2} ms",
        col.raw_bytes(),
        col.encoded_bytes(),
        col.compression_ratio(),
        col.shredded_paths().len()
    );
    println!(
        "  Pushed-down filters: eq_text={eq_us:.1} us ({} hits) | range_i64={rng_us:.1} us ({} hits) | like={like_us:.1} us ({} hits) | @> contains={cont_us:.1} us ({} hits)\n",
        eq_hits.len(),
        rng_hits.len(),
        like_hits.len(),
        cont_hits.len()
    );

    // 3. Prolly Tree 10,000-key 1%-edit O(diff) Sync
    let n_keys = 10_000u64;
    let base: Vec<(Vec<u8>, Vec<u8>)> = (0..n_keys)
        .map(|i| {
            (
                encode_u64_key(i).to_vec(),
                format!("val-{i:06}").into_bytes(),
            )
        })
        .collect();
    let mut edited = base.clone();
    for item in edited.iter_mut().take(5_100).skip(5_000) {
        item.1 = b"updated-value-v2".to_vec();
    }
    let mut store = ChunkStore::new();
    let t_pbuild = Instant::now();
    let root_a = ProllyTree::from_sorted_entries(&mut store, &base);
    let pbuild_ms = t_pbuild.elapsed().as_secs_f64() * 1000.0;
    let root_b = ProllyTree::from_sorted_entries(&mut store, &edited);

    let t_diff = Instant::now();
    let diff = ProllyTree::diff(&store, &root_a, &root_b).unwrap();
    let diff_us = t_diff.elapsed().as_secs_f64() * 1e6;

    println!("=== S3: BLAKE3 PROLLY TREE O(diff) SYNC (10,000 keys, 1% contiguous edit) ===");
    println!("  Build 10k tree:   {pbuild_ms:7.2} ms");
    println!(
        "  Diff 1% change:   {diff_us:7.1} us | ops={} | entries_skipped={}/{} ({:.2}%) | nodes_visited={}\n",
        diff.ops.len(),
        diff.entries_skipped,
        n_keys,
        100.0 * diff.entries_skipped as f64 / n_keys as f64,
        diff.nodes_visited
    );

    // 4. 5,000-Box 2D Spatial R-Tree
    let mut rt = RTreeIndex::new(2);
    let mut srng = SplitMix64::new(0x5254_5245);
    let t_rt_ins = Instant::now();
    for id in 0..5_000i64 {
        let x = (srng.next_u64() % 10_000) as f64;
        let y = (srng.next_u64() % 10_000) as f64;
        rt.insert(id, BBox::new_2d(x, x + 25.0, y, y + 25.0).unwrap());
    }
    let rt_ins_ms = t_rt_ins.elapsed().as_secs_f64() * 1000.0;

    let qbox = BBox::new_2d(4500.0, 5000.0, 4500.0, 5000.0).unwrap();
    let t_ov = Instant::now();
    let ov_hits = rt.search_overlap(&qbox);
    let ov_us = t_ov.elapsed().as_secs_f64() * 1e6;

    let t_knn = Instant::now();
    let knn = rt.nearest_k(&[5000.0, 5000.0], 10);
    let knn_us = t_knn.elapsed().as_secs_f64() * 1e6;

    println!("=== S4: SPATIAL 2D R-TREE (5,000 bounding boxes) ===");
    println!(
        "  Insert 5,000 boxes: {rt_ins_ms:6.2} ms | overlap query: {ov_us:6.1} us ({} hits) | 10-NN: {knn_us:6.1} us ({} hits)\n",
        ov_hits.len(),
        knn.len()
    );

    // 5. Linux io_uring O_DIRECT 64-Page Batch Read + Bottom-Up Bulk Load + Per-Page AEAD
    let tmp = PathBuf::from(format!("/tmp/dinkydb_v03_bench_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    // 5a. Bottom-up 92%-packed bulk_insert_table (20,000 rows)
    let dk_path = tmp.join("bulk20k.dinky");
    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.durability = DurabilityMode::CheckpointSync;
    let db = Database::open(&dk_path, cfg).unwrap();
    db.create_table("q").unwrap();
    let kvs: Vec<(Vec<u8>, Vec<u8>)> = (1..=20_000u64)
        .map(|i| {
            let row = encode_row(&[
                Value::Timestamp((1_766_000_000 + i * 2) as i64),
                Value::Int((i % 2) as i64),
                Value::Text(format!("node-{:04}.example.net", i % 500)),
            ]);
            (encode_u64_key(i).to_vec(), row)
        })
        .collect();
    let t_bulk = Instant::now();
    let inserted = db.bulk_insert_table("q", kvs).unwrap();
    let bulk_ms = t_bulk.elapsed().as_secs_f64() * 1000.0;
    let bulk_bytes = fs::metadata(&dk_path).unwrap().len();
    assert_eq!(inserted, 20_000);

    // 5b. io_uring O_DIRECT 64-page batch read (1 MiB in 1 submit_and_wait)
    let io_path = tmp.join("uring_pages.bin");
    let best_io = open_best_io(&io_path, DEFAULT_PAGE_SIZE, true).unwrap();
    let page_buf = vec![0xA5u8; DEFAULT_PAGE_SIZE];
    for pid in 0..64u64 {
        best_io.write_page_raw(pid, &page_buf).unwrap();
    }
    best_io.sync_data().unwrap();
    let pids: Vec<u64> = (0..64u64).collect();
    let t_uring = Instant::now();
    let batch = best_io.read_pages_batch(&pids).unwrap();
    let uring_us = t_uring.elapsed().as_secs_f64() * 1e6;
    assert_eq!(batch.len(), 64);

    // 5c. Per-page XChaCha20-Poly1305 AEAD throughput (64 x 16 KiB pages = 1 MiB)
    let enc_path = tmp.join("aead_pages.bin");
    let raw_io = PosixFileIo::open(&enc_path, DEFAULT_PAGE_SIZE).unwrap();
    let enc_io =
        EncryptedStorageIo::new(raw_io, b"bench-master-key-32-bytes-000000", b"bench-salt")
            .unwrap();
    let plain_page = vec![0x5Au8; enc_io.page_size()];
    let t_ew = Instant::now();
    for pid in 0..64u64 {
        enc_io.write_page_raw(pid, &plain_page).unwrap();
    }
    let ew_ms = t_ew.elapsed().as_secs_f64() * 1000.0;
    let mut read_buf = vec![0u8; enc_io.page_size()];
    let t_er = Instant::now();
    for pid in 0..64u64 {
        enc_io.read_page_raw(pid, &mut read_buf).unwrap();
        assert_eq!(read_buf[0], 0x5Au8);
    }
    let er_ms = t_er.elapsed().as_secs_f64() * 1000.0;
    let mib = (64 * plain_page.len()) as f64 / (1024.0 * 1024.0);

    println!("=== S5: IO_URING, BOTTOM-UP BULK LOAD & PER-PAGE XCHACHA20-POLY1305 AEAD ===");
    println!(
        "  20k Bulk Load (92%-packed): {bulk_ms:6.2} ms ({:.0} rows/s) | footprint={:.2} MiB ({bulk_bytes} B)",
        20_000.0 / (bulk_ms / 1000.0),
        bulk_bytes as f64 / (1024.0 * 1024.0)
    );
    println!(
        "  io_uring 64-page batch (1 MiB): {uring_us:6.1} us ({:.1} MiB/s)",
        1.0 / (uring_us / 1e6)
    );
    println!(
        "  AEAD XChaCha20-Poly1305:    seal={:.1} MiB/s ({ew_ms:.2} ms) | open={:.1} MiB/s ({er_ms:.2} ms)",
        mib / (ew_ms / 1000.0),
        mib / (er_ms / 1000.0)
    );

    let _ = fs::remove_dir_all(&tmp);
}
