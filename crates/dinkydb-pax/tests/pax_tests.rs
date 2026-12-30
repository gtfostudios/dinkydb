use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use dinkydb_core::{
    encode_row, encode_u64_key, DinkyConfig, IsolationMode, NamedProfile, StorageEngine, Value,
};
use dinkydb_io::{BufferPool, IoError, PageKind, StorageIo, WalIo};
use dinkydb_pax::{
    compact_table_to_pax, ColumnSchema, ColumnType, PaxError, PaxTableSegment, PAX_BLOCK_ROWS,
};

/// Minimal deterministic in-memory page store implementing `StorageIo`.
struct MemIo {
    page_size: usize,
    pages: Mutex<BTreeMap<u64, Vec<u8>>>,
}

impl MemIo {
    fn new(page_size: usize) -> Self {
        Self {
            page_size,
            pages: Mutex::new(BTreeMap::new()),
        }
    }
}

impl StorageIo for MemIo {
    fn page_size(&self) -> usize {
        self.page_size
    }

    fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let map = self.pages.lock().unwrap();
        let src = map.get(&page_id).ok_or(IoError::OutOfBounds { page_id })?;
        buf.copy_from_slice(src);
        Ok(())
    }

    fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError> {
        self.pages.lock().unwrap().insert(page_id, buf.to_vec());
        Ok(())
    }

    fn sync_data(&self) -> Result<(), IoError> {
        Ok(())
    }

    fn file_len(&self) -> Result<u64, IoError> {
        let map = self.pages.lock().unwrap();
        Ok(map
            .keys()
            .max()
            .map_or(0, |m| (m + 1) * self.page_size as u64))
    }
}

/// Minimal deterministic in-memory WAL implementing `WalIo`.
struct MemWalIo {
    buf: Mutex<Vec<u8>>,
}

impl MemWalIo {
    fn new() -> Self {
        Self {
            buf: Mutex::new(Vec::new()),
        }
    }
}

impl WalIo for MemWalIo {
    fn append(&self, bytes: &[u8]) -> Result<u64, IoError> {
        let mut buf = self.buf.lock().unwrap();
        buf.extend_from_slice(bytes);
        Ok(buf.len() as u64)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        Ok(())
    }

    fn read_all(&self) -> Result<Vec<u8>, IoError> {
        Ok(self.buf.lock().unwrap().clone())
    }

    fn truncate_to(&self, len: u64) -> Result<(), IoError> {
        self.buf.lock().unwrap().truncate(len as usize);
        Ok(())
    }

    fn len_bytes(&self) -> Result<u64, IoError> {
        Ok(self.buf.lock().unwrap().len() as u64)
    }
}

fn dns_schema() -> Vec<ColumnSchema> {
    vec![
        ColumnSchema::new("ts", ColumnType::Timestamp),
        ColumnSchema::new("rcode", ColumnType::Int),
        ColumnSchema::new("latency_ms", ColumnType::Float),
        ColumnSchema::new("blocked", ColumnType::Bool),
        ColumnSchema::new("domain", ColumnType::Text),
        ColumnSchema::new("client_ip", ColumnType::Ip),
        ColumnSchema::new("trace_id", ColumnType::Uuid),
        ColumnSchema::new("raw_opt", ColumnType::Blob),
    ]
}

fn build_dns_rows(count: usize) -> Vec<Vec<Value>> {
    let domains = [
        "api.service-alpha.example.net",
        "cdn.assets-edge.example.net",
        "metrics.telemetry-hub.example.net",
        "ads.tracker-node-1.example.net",
        "ads.tracker-node-2.example.net",
        "auth.identity-core.example.net",
        "static.media-cache.example.net",
        "dns.resolver-west.example.net",
    ];
    let ips = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5)),
        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    ];
    let base_ts = 1_760_000_000_000i64;
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let ts = base_ts + (i as i64) * 100 + ((i as i64 * 7) % 11);
        let rcode = if i % 50 == 0 {
            3 // NXDOMAIN
        } else if i % 20 == 0 {
            2 // SERVFAIL
        } else {
            0 // NOERROR
        };
        let latency_ms = ((15 + (i % 40) * 5) as f64) / 10.0;
        let blocked = i % 4 == 3 || i % 8 == 4;
        let domain = Value::Text(domains[i % domains.len()].to_string());
        let client_ip = Value::Ip(ips[i % ips.len()]);
        let mut uuid = [0u8; 16];
        uuid[0] = (i % 8) as u8;
        uuid[15] = (i % 4) as u8;
        let raw_opt = Value::Blob(if i % 2 == 0 {
            vec![0x01, 0x00]
        } else {
            vec![0x01, 0x02, 0x03, 0x04]
        });
        rows.push(vec![
            Value::Timestamp(ts),
            Value::Int(rcode),
            Value::Float(latency_ms),
            Value::Bool(blocked),
            domain,
            client_ip,
            Value::Uuid(uuid),
            raw_opt,
        ]);
    }
    rows
}

#[test]
fn dns_10k_compression_brin_grafite_pgm_like_and_roundtrip() {
    let schema = dns_schema();
    let rows = build_dns_rows(10_000);
    let seg = PaxTableSegment::from_rows(schema.clone(), &rows).unwrap();

    assert_eq!(seg.row_count(), 10_000);
    assert_eq!(seg.block_count(), 10_000usize.div_ceil(PAX_BLOCK_ROWS));
    assert!(seg.is_sorted_column(0));
    assert!(seg.brin_index(0).is_some());
    assert!(seg.grafite_filter(0).is_some());
    assert!(seg.pgm_index(0).is_some());
    assert!(seg.radix_spline(0).is_some());

    let ratio = seg.compression_ratio();
    eprintln!(
        "DNS 10k stats: raw={} B, encoded={} B (data={} B), ratio={ratio:.2}x, data_ratio={:.2}x",
        seg.raw_size_bytes(),
        seg.encoded_size_bytes(),
        seg.encoded_data_bytes(),
        seg.raw_size_bytes() as f64 / seg.encoded_data_bytes().max(1) as f64
    );
    assert!(
        ratio > 8.0,
        "expected >8x compression on 10k DNS rows, got {ratio:.2}x (raw={} B, encoded={} B, data={} B)",
        seg.raw_size_bytes(),
        seg.encoded_size_bytes(),
        seg.encoded_data_bytes()
    );

    // 1. BRIN O(1) block skip on a narrow timestamp window inside block #5.
    let ts_col = seg.scan_column_i64(0).unwrap();
    let lo_ts = ts_col[5_200].unwrap();
    let hi_ts = ts_col[5_299].unwrap();
    let res = seg.filter_range_i64_with_stats(0, lo_ts, hi_ts).unwrap();
    assert_eq!(res.row_ids, (5_200u32..=5_299u32).collect::<Vec<_>>());
    assert_eq!(res.blocks_scanned, 1);
    assert_eq!(res.blocks_skipped_brin, seg.block_count() - 1);
    assert!(!res.skipped_by_grafite);

    // 2. Grafite static range filter skips an absent gap / out-of-range interval.
    let absent = seg
        .filter_range_i64_with_stats(0, 1_760_000_000_000 - 10_000, 1_760_000_000_000 - 1)
        .unwrap();
    assert!(absent.row_ids.is_empty());
    assert!(absent.skipped_by_grafite);
    assert_eq!(absent.blocks_scanned, 0);

    // Verify zero false negatives across sparse point queries on Grafite.
    let gf = seg.grafite_filter(0).unwrap();
    for (i, ts_opt) in ts_col.iter().enumerate().step_by(17) {
        let ts = ts_opt.unwrap();
        assert!(
            gf.may_contain_point(dinkydb_pax::encode_i64_ord(ts)),
            "false negative at row {i}"
        );
    }

    // 3. PGM/RadixSpline exact lookup on sorted monotonic timestamp column.
    for target_row in [0usize, 1023, 1024, 5555, 9999] {
        let target = ts_col[target_row].unwrap();
        assert_eq!(
            seg.lookup_sorted_i64(0, target).unwrap(),
            vec![target_row as u32]
        );
    }
    assert!(seg
        .lookup_sorted_i64(0, ts_col[5000].unwrap() + 1)
        .unwrap()
        .is_empty());

    // 4. Compressed-domain SQL LIKE on DICT-FSST text column.
    let ads_ids = seg.filter_like_text(4, "ads.tracker-node-_%").unwrap();
    let expected_ads: Vec<u32> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, r)| match &r[4] {
            Value::Text(s) if s.starts_with("ads.tracker-node-") => Some(i as u32),
            _ => None,
        })
        .collect();
    assert_eq!(ads_ids, expected_ads);
    assert_eq!(ads_ids.len(), 2_500);

    // 5. BufferPool persistence roundtrip with explicit flush + cache drop (forces disk + BLAKE3 verify).
    let io = Arc::new(MemIo::new(4096));
    let pool = BufferPool::new(io, 32).unwrap();
    let start_page = seg.write_to_pool(&pool, 7).unwrap();
    pool.flush_all().unwrap();
    pool.drop_clean_cache();

    let loaded = PaxTableSegment::read_from_pool(&pool, start_page).unwrap();
    assert_eq!(loaded.row_count(), seg.row_count());
    assert_eq!(loaded.schema(), seg.schema());
    assert!(loaded.is_sorted_column(0));
    assert!(loaded.pgm_index(0).is_some());
    assert!(loaded.grafite_filter(0).is_some());

    // Verify materialized sample rows across every block match exactly.
    let sample_ids: Vec<u32> = (0..10_000u32).step_by(37).collect();
    let mat = loaded.materialize_rows(&sample_ids).unwrap();
    for (row_vals, &rid) in mat.iter().zip(&sample_ids) {
        assert_eq!(row_vals, &rows[rid as usize], "mismatch at row {rid}");
    }
    assert_eq!(
        loaded.filter_like_text(4, "ads.tracker-node-_%").unwrap(),
        expected_ads
    );
    assert_eq!(
        loaded.filter_range_i64(0, lo_ts, hi_ts).unwrap(),
        (5_200u32..=5_299u32).collect::<Vec<_>>()
    );
}

#[test]
fn signed_i64_ordering_and_duplicates_in_learned_index() {
    let schema = vec![ColumnSchema::new("val", ColumnType::Int)];
    let mut vals = vec![i64::MIN, -1_000_000, -1, -1, 0, 0, 0, 42, 42, 100];
    // Pad to >= 16 rows so PGM + RadixSpline are built.
    vals.extend((101..140).map(|x| x * 10));
    vals.push(i64::MAX);
    let rows: Vec<Vec<Value>> = vals.iter().map(|&v| vec![Value::Int(v)]).collect();
    let seg = PaxTableSegment::from_rows(schema, &rows).unwrap();

    assert!(seg.is_sorted_column(0));
    assert!(seg.pgm_index(0).is_some());
    assert_eq!(seg.lookup_sorted_i64(0, i64::MIN).unwrap(), vec![0]);
    assert_eq!(seg.lookup_sorted_i64(0, -1).unwrap(), vec![2, 3]);
    assert_eq!(seg.lookup_sorted_i64(0, 0).unwrap(), vec![4, 5, 6]);
    assert_eq!(seg.lookup_sorted_i64(0, 42).unwrap(), vec![7, 8]);
    assert_eq!(
        seg.lookup_sorted_i64(0, i64::MAX).unwrap(),
        vec![(vals.len() - 1) as u32]
    );
    assert_eq!(
        seg.filter_range_i64(0, -1, 42).unwrap(),
        vec![2, 3, 4, 5, 6, 7, 8]
    );
}

#[test]
fn nulls_roaring_bitmap_excluded_from_filters_and_all_null_block() {
    let schema = vec![
        ColumnSchema::new("id", ColumnType::Int),
        ColumnSchema::new("note", ColumnType::Text),
        ColumnSchema::new("score", ColumnType::Float),
        ColumnSchema::new("flag", ColumnType::Bool),
        ColumnSchema::new("addr", ColumnType::Ip),
        ColumnSchema::new("uid", ColumnType::Uuid),
        ColumnSchema::new("raw", ColumnType::Blob),
    ];

    let mut rows = Vec::with_capacity(2048);
    // Block 0: all NULLs!
    for _ in 0..1024 {
        rows.push(vec![Value::Null; 7]);
    }
    // Block 1: alternating valid and NULL rows.
    for i in 0..1024 {
        if i % 3 == 0 {
            rows.push(vec![Value::Null; 7]);
        } else {
            rows.push(vec![
                Value::Int(i as i64 - 500),
                Value::Text(format!("item-{i}")),
                Value::Float((i as f64) * 0.5),
                Value::Bool(i % 2 == 0),
                Value::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, (i % 250) as u8))),
                Value::Uuid([i as u8; 16]),
                Value::Blob(vec![i as u8, 0xAA]),
            ]);
        }
    }

    let seg = PaxTableSegment::from_rows(schema, &rows).unwrap();
    let null_bm = seg.null_bitmap(0).unwrap();
    assert_eq!(null_bm.cardinality(), 1024 + 342);
    assert!(!seg.is_sorted_column(0));

    // All-NULL block 0 MUST be skipped by BRIN.
    let res = seg.filter_range_i64_with_stats(0, -1000, 1000).unwrap();
    assert_eq!(res.blocks_skipped_brin, 1);
    assert_eq!(res.blocks_scanned, 1);
    assert_eq!(res.row_ids.len(), 1024 - 342);
    for &rid in &res.row_ids {
        assert!(rid >= 1024 && !null_bm.contains(rid));
    }

    // Pattern "%" MUST NOT match NULL rows!
    let all_text = seg.filter_like_text(1, "%").unwrap();
    assert_eq!(all_text.len(), 1024 - 342);
    for &rid in &all_text {
        assert!(!seg.null_bitmap(1).unwrap().contains(rid));
    }

    // Full materialization matches input row-by-row.
    let all_ids: Vec<u32> = (0..2048u32).collect();
    let mat = seg.materialize_rows(&all_ids).unwrap();
    assert_eq!(mat, rows);
}

#[test]
fn float_bit_exact_edge_cases_across_pool_roundtrip() {
    let schema = vec![ColumnSchema::new("f", ColumnType::Float)];
    let mut vals: Vec<f64> = (0..256).map(|i| ((1000 + i * 25) as f64) / 100.0).collect();
    vals[1] = -0.0;
    vals[2] = 0.0;
    vals[3] = f64::INFINITY;
    vals[4] = f64::NEG_INFINITY;
    vals[5] = f64::NAN;
    let rows: Vec<Vec<Value>> = vals.iter().map(|&f| vec![Value::Float(f)]).collect();

    let seg = PaxTableSegment::from_rows(schema, &rows).unwrap();
    let io = Arc::new(MemIo::new(4096));
    let pool = BufferPool::new(io, 16).unwrap();
    let pid = seg.write_to_pool(&pool, 1).unwrap();
    pool.flush_all().unwrap();
    pool.drop_clean_cache();

    let loaded = PaxTableSegment::read_from_pool(&pool, pid).unwrap();
    let ids: Vec<u32> = (0..vals.len() as u32).collect();
    let mat = loaded.materialize_rows(&ids).unwrap();
    for (i, row) in mat.iter().enumerate() {
        let Value::Float(got) = row[0] else {
            panic!("expected float at {i}");
        };
        assert_eq!(got.to_bits(), vals[i].to_bits(), "bit drift at {i}");
    }
}

#[test]
fn compact_table_to_pax_from_storage_engine() {
    let io: Arc<dyn StorageIo> = Arc::new(MemIo::new(16_384));
    let wal_io: Arc<dyn WalIo> = Arc::new(MemWalIo::new());
    let cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    let engine = StorageEngine::open(io, wal_io, cfg).unwrap();

    let schema = vec![
        ColumnSchema::new("seq", ColumnType::Int),
        ColumnSchema::new("host", ColumnType::Text),
        ColumnSchema::new("ok", ColumnType::Bool),
    ];

    engine.create_table("events").unwrap();
    let mut expected_rows = Vec::new();
    let mut tx = engine.begin(IsolationMode::Si);
    for i in 0..1500u64 {
        let row = vec![
            Value::Int(i as i64 * 10),
            Value::Text(format!("srv-{}.lan", i % 6)),
            Value::Bool(i % 5 != 0),
        ];
        tx.put("events", &encode_u64_key(i), &encode_row(&row))
            .unwrap();
        expected_rows.push(row);
    }
    tx.commit().unwrap();

    let seg = compact_table_to_pax(&engine, "events", schema).unwrap();
    assert_eq!(seg.row_count(), 1500);
    assert!(seg.is_sorted_column(0));
    assert_eq!(seg.lookup_sorted_i64(0, 7770).unwrap(), vec![777]);
    assert_eq!(seg.filter_like_text(1, "srv-2%").unwrap().len(), 250);

    let mat = seg.materialize_rows(&[0, 777, 1499]).unwrap();
    assert_eq!(mat[0], expected_rows[0]);
    assert_eq!(mat[1], expected_rows[777]);
    assert_eq!(mat[2], expected_rows[1499]);
}

#[test]
fn empty_segment_validation_and_corrupt_chain_errors() {
    assert!(matches!(
        PaxTableSegment::from_rows(vec![], &[]),
        Err(PaxError::EmptySchema)
    ));

    let schema = vec![ColumnSchema::new("x", ColumnType::Int)];
    let empty = PaxTableSegment::from_rows(schema.clone(), &[]).unwrap();
    assert_eq!(empty.row_count(), 0);
    assert!(empty.scan_column_i64(0).unwrap().is_empty());
    assert!(empty.filter_range_i64(0, 0, 100).unwrap().is_empty());
    assert!(empty.materialize_rows(&[]).unwrap().is_empty());

    assert!(matches!(
        PaxTableSegment::from_rows(schema.clone(), &[vec![Value::Text("wrong".into())]]),
        Err(PaxError::TypeMismatch { .. })
    ));
    assert!(matches!(
        PaxTableSegment::from_rows(schema, &[vec![Value::Int(1), Value::Int(2)]]),
        Err(PaxError::ColumnCountMismatch { .. })
    ));
    assert!(matches!(
        empty.scan_column_i64(9),
        Err(PaxError::ColumnOutOfBounds { .. })
    ));
    assert!(matches!(
        empty.materialize_rows(&[0]),
        Err(PaxError::RowOutOfBounds { .. })
    ));

    // Reject wrong page kind and cyclic page chains.
    let io = Arc::new(MemIo::new(4096));
    let pool = BufferPool::new(io, 16).unwrap();
    pool.put_page(5, 1, PageKind::RowBTreeLeaf, b"not-pax".to_vec())
        .unwrap();
    assert!(PaxTableSegment::read_from_pool(&pool, 5).is_err());

    let mut cyc = Vec::new();
    cyc.extend_from_slice(b"PAX1");
    cyc.extend_from_slice(&6u64.to_le_bytes()); // points to itself!
    cyc.extend_from_slice(&0u32.to_le_bytes());
    pool.put_page(6, 1, PageKind::PaxColumnar, cyc).unwrap();
    assert!(PaxTableSegment::read_from_pool(&pool, 6).is_err());
}
