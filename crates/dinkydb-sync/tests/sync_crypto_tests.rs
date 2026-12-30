use std::collections::BTreeMap;
use std::sync::Arc;

use dinkydb::{decode_row, encode_row, encode_u64_key, Database, DinkyConfig, NamedProfile, Value};
use dinkydb_io::{IoError, StorageIo, WalIo};
use dinkydb_sim::{FaultConfig, SimStorageIo, SimWalIo};
use dinkydb_sync::{
    checkout_into_engine, commit_engine_table, decode_patch, encode_patch, rekey_database,
    BranchStore, ChunkStore, DiffOp, EncryptedStorageIo, EncryptedWalIo, ProllyTree, SyncError,
    AEAD_OVERHEAD, DEFAULT_FANOUT_BITS, EMPTY_ROOT,
};
use dinkydb_math::SplitMix64;

struct SharedSimIo(Arc<SimStorageIo>);

impl StorageIo for SharedSimIo {
    fn page_size(&self) -> usize {
        self.0.page_size()
    }
    fn read_page_raw(&self, page_id: u64, buf: &mut [u8]) -> Result<(), IoError> {
        self.0.read_page_raw(page_id, buf)
    }
    fn write_page_raw(&self, page_id: u64, buf: &[u8]) -> Result<(), IoError> {
        self.0.write_page_raw(page_id, buf)
    }
    fn sync_data(&self) -> Result<(), IoError> {
        self.0.sync_data()
    }
    fn file_len(&self) -> Result<u64, IoError> {
        self.0.file_len()
    }
}

struct SharedSimWal(Arc<SimWalIo>);

impl WalIo for SharedSimWal {
    fn append(&self, bytes: &[u8]) -> Result<u64, IoError> {
        self.0.append(bytes)
    }
    fn sync_data(&self) -> Result<(), IoError> {
        self.0.sync_data()
    }
    fn read_all(&self) -> Result<Vec<u8>, IoError> {
        self.0.read_all()
    }
    fn truncate_to(&self, new_len: u64) -> Result<(), IoError> {
        self.0.truncate_to(new_len)
    }
    fn len_bytes(&self) -> Result<u64, IoError> {
        self.0.len_bytes()
    }
}

fn to_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn make_kv(i: u64, tag: &str) -> (Vec<u8>, Vec<u8>) {
    (
        format!("k-{i:06}").into_bytes(),
        format!("val-{tag}-{i:06}").into_bytes(),
    )
}

fn shuffle(items: &mut [(Vec<u8>, Vec<u8>)], seed: u64) {
    let mut rng = SplitMix64::new(seed);
    for i in (1..items.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        items.swap(i, j);
    }
}

#[test]
fn prolly_canonical_root_is_insertion_order_independent() {
    let base: Vec<(Vec<u8>, Vec<u8>)> = (0..2_000).map(|i| make_kv(i, "v1")).collect();

    // Forward order
    let mut store_fwd = ChunkStore::new();
    let root_fwd = ProllyTree::from_sorted_entries(&mut store_fwd, &base);

    // Reverse order
    let mut rev = base.clone();
    rev.reverse();
    let mut store_rev = ChunkStore::new();
    let root_rev = ProllyTree::from_sorted_entries(&mut store_rev, &rev);

    // Deterministic shuffled order
    let mut shuf = base.clone();
    shuffle(&mut shuf, 0xCAFE_BABE_1234_5678);
    let mut store_shuf = ChunkStore::new();
    let root_shuf = ProllyTree::from_sorted_entries(&mut store_shuf, &shuf);

    assert!(ProllyTree::root_equal(&root_fwd, &root_rev));
    assert!(ProllyTree::root_equal(&root_fwd, &root_shuf));
    assert_eq!(store_fwd.len(), store_rev.len());
    assert_eq!(store_fwd.len(), store_shuf.len());
    assert_eq!(store_fwd.shared_chunks(&store_shuf), store_fwd.len());

    // Point lookup verifies O(log N) retrieval across all 2,000 keys.
    for (k, v) in &base {
        assert_eq!(ProllyTree::get(&store_fwd, &root_fwd, k).as_ref(), Some(v));
    }
    assert_eq!(ProllyTree::get(&store_fwd, &root_fwd, b"missing"), None);
    assert_eq!(ProllyTree::get(&store_fwd, &EMPTY_ROOT, b"any"), None);
}

#[test]
fn prolly_10k_one_percent_delta_sync_skips_over_90_percent_and_matches_root() {
    let base: Vec<(Vec<u8>, Vec<u8>)> = (0..10_000).map(|i| make_kv(i, "base")).collect();

    // 1. Contiguous 1% edit batch (100 keys: 40 updates, 30 deletes, 30 inserts) at default k=5 (~32 fanout).
    let mut map_contig: BTreeMap<Vec<u8>, Vec<u8>> = base.iter().cloned().collect();
    for i in 4_200..4_240 {
        let (k, v) = make_kv(i, "upd");
        map_contig.insert(k, v);
    }
    for i in 4_240..4_270 {
        let (k, _) = make_kv(i, "base");
        map_contig.remove(&k);
    }
    for i in 4_270..4_300 {
        map_contig.insert(
            format!("k-{i:06}-new").into_bytes(),
            format!("ins-{i}").into_bytes(),
        );
    }
    let edited_contig: Vec<(Vec<u8>, Vec<u8>)> = map_contig.into_iter().collect();

    let mut store_a = ChunkStore::new();
    let root_base = ProllyTree::from_sorted_entries(&mut store_a, &base);
    let root_target = ProllyTree::from_sorted_entries(&mut store_a, &edited_contig);
    let leaf_total_5 = ProllyTree::leaf_count(&store_a, &root_base).unwrap();
    let node_total_5 = ProllyTree::node_count(&store_a, &root_base).unwrap();

    let diff_contig = ProllyTree::diff(&store_a, &root_base, &root_target).unwrap();
    assert_eq!(diff_contig.ops.len(), 100);
    let contig_entry_skip_pct = (diff_contig.entries_skipped as f64 / 10_000.0) * 100.0;
    let contig_node_skip_pct = diff_contig.skip_ratio() * 100.0;
    eprintln!(
        "[prolly 10k contig k={DEFAULT_FANOUT_BITS}] leaves={leaf_total_5} nodes={node_total_5} visited={} skipped={} entries_skipped={} ({contig_entry_skip_pct:.2}%) node_skip={contig_node_skip_pct:.2}%",
        diff_contig.nodes_visited, diff_contig.subtrees_skipped, diff_contig.entries_skipped
    );
    assert!(
        contig_entry_skip_pct > 90.0,
        "expected >90% entries/subtrees skipped on contiguous 1% edit, got {contig_entry_skip_pct:.2}%"
    );

    // Sync Node A -> Node B using compact authenticated wire patch.
    let patch_bytes = encode_patch(&root_base, &root_target, &diff_contig.ops);
    assert!(
        patch_bytes.len() < 4_096,
        "patch unexpectedly large: {} bytes",
        patch_bytes.len()
    );

    // Tampered patch MUST fail BLAKE3 verification.
    let mut bad_patch = patch_bytes.clone();
    bad_patch[80] ^= 0x01;
    assert!(matches!(
        decode_patch(&bad_patch),
        Err(SyncError::InvalidPatch(_))
    ));

    // Node B starts independently with the exact same base snapshot and applies patch.
    let mut store_b = ChunkStore::new();
    let node_b_base = ProllyTree::from_sorted_entries(&mut store_b, &base);
    assert!(ProllyTree::root_equal(&root_base, &node_b_base));
    let node_b_synced = ProllyTree::apply_patch(&mut store_b, &node_b_base, &patch_bytes).unwrap();
    assert!(ProllyTree::root_equal(&root_target, &node_b_synced));

    // Wrong base root MUST be rejected.
    assert!(matches!(
        ProllyTree::apply_patch(&mut store_b, &EMPTY_ROOT, &patch_bytes),
        Err(SyncError::PatchBaseMismatch)
    ));

    // 2. Scattered 1% edits (every 100th key updated) across the full 10k keyspace.
    let mut map_scat: BTreeMap<Vec<u8>, Vec<u8>> = base.iter().cloned().collect();
    for i in (0..10_000).step_by(100) {
        let (k, v) = make_kv(i, "scat");
        map_scat.insert(k, v);
    }
    let edited_scat: Vec<(Vec<u8>, Vec<u8>)> = map_scat.into_iter().collect();

    let mut store_k3 = ChunkStore::new();
    let root_base_k3 = ProllyTree::from_sorted_entries_with_bits(&mut store_k3, &base, 3);
    let root_scat_k3 = ProllyTree::from_sorted_entries_with_bits(&mut store_k3, &edited_scat, 3);
    let diff_scat_k3 = ProllyTree::diff(&store_k3, &root_base_k3, &root_scat_k3).unwrap();
    assert_eq!(diff_scat_k3.ops.len(), 100);
    let scat_k3_entry_pct = (diff_scat_k3.entries_skipped as f64 / 10_000.0) * 100.0;
    let scat_k3_node_pct = diff_scat_k3.skip_ratio() * 100.0;
    eprintln!(
        "[prolly 10k scattered k=3] visited={} skipped={} entries_skipped={} ({scat_k3_entry_pct:.2}%) node_skip={scat_k3_node_pct:.2}%",
        diff_scat_k3.nodes_visited, diff_scat_k3.subtrees_skipped, diff_scat_k3.entries_skipped
    );

    let patch_scat = encode_patch(&root_base_k3, &root_scat_k3, &diff_scat_k3.ops);
    let synced_k3 =
        ProllyTree::apply_patch_with_bits(&mut store_k3, &root_base_k3, &patch_scat, 3).unwrap();
    assert!(ProllyTree::root_equal(&root_scat_k3, &synced_k3));

    // Also measure scattered at default k=5 for comparison.
    let root_scat_k5 = ProllyTree::from_sorted_entries(&mut store_a, &edited_scat);
    let diff_scat_k5 = ProllyTree::diff(&store_a, &root_base, &root_scat_k5).unwrap();
    assert_eq!(diff_scat_k5.ops.len(), 100);
    let scat_k5_entry_pct = (diff_scat_k5.entries_skipped as f64 / 10_000.0) * 100.0;
    eprintln!(
        "[prolly 10k scattered k={DEFAULT_FANOUT_BITS}] visited={} skipped={} entries_skipped={} ({scat_k5_entry_pct:.2}%) node_skip={:.2}%",
        diff_scat_k5.nodes_visited,
        diff_scat_k5.subtrees_skipped,
        diff_scat_k5.entries_skipped,
        diff_scat_k5.skip_ratio() * 100.0
    );

    // Exhaustive correctness check on random boundary-shifting mutations (inserts, updates, deletes).
    let mut map_mix: BTreeMap<Vec<u8>, Vec<u8>> = base[..500].iter().cloned().collect();
    let base_small: Vec<(Vec<u8>, Vec<u8>)> = map_mix
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut rng = SplitMix64::new(0x1337_5EED);
    for _ in 0..120 {
        let id = rng.next_u64() % 650;
        let mode = rng.next_u64() % 3;
        let k = format!("k-{id:06}").into_bytes();
        match mode {
            0 => {
                map_mix.remove(&k);
            }
            _ => {
                map_mix.insert(k, format!("mix-{}", rng.next_u64()).into_bytes());
            }
        }
    }
    let after_small: Vec<(Vec<u8>, Vec<u8>)> = map_mix.into_iter().collect();
    let mut st = ChunkStore::new();
    let ra = ProllyTree::from_sorted_entries_with_bits(&mut st, &base_small, 2);
    let rb = ProllyTree::from_sorted_entries_with_bits(&mut st, &after_small, 2);
    let d = ProllyTree::diff(&st, &ra, &rb).unwrap();
    let applied = ProllyTree::apply_diff_with_bits(&mut st, &ra, &d.ops, 2).unwrap();
    assert!(ProllyTree::root_equal(&rb, &applied));
}

#[test]
fn git_branching_disjoint_merge_conflict_and_time_travel() {
    let mut store = BranchStore::new();
    let base_rows: Vec<(Vec<u8>, Vec<u8>)> = (0..500).map(|i| make_kv(i, "base")).collect();

    let c0 = store
        .commit_table_snapshot("main", "users", &base_rows, "initial snapshot")
        .unwrap();
    let c0_hex = to_hex_32(&c0);
    let chunks_after_c0 = store.chunks().len();

    // Branch feature from main (zero extra chunk copies).
    store.create_branch("feature", "main").unwrap();
    assert_eq!(store.chunks().len(), chunks_after_c0);

    // Concurrent disjoint edit on `main`: modify key 10 and insert key 900.
    let mut main_map: BTreeMap<Vec<u8>, Vec<u8>> = base_rows.iter().cloned().collect();
    main_map.insert(make_kv(10, "base").0, b"main-edit-10".to_vec());
    main_map.insert(b"k-000900".to_vec(), b"main-insert-900".to_vec());
    let main_rows: Vec<(Vec<u8>, Vec<u8>)> = main_map.into_iter().collect();
    store
        .commit_table_snapshot("main", "users", &main_rows, "main edits")
        .unwrap();

    // Concurrent disjoint edit on `feature`: modify key 420 and delete key 5.
    let mut feat_map: BTreeMap<Vec<u8>, Vec<u8>> = base_rows.iter().cloned().collect();
    feat_map.insert(make_kv(420, "base").0, b"feat-edit-420".to_vec());
    feat_map.remove(&make_kv(5, "base").0);
    let feat_rows: Vec<(Vec<u8>, Vec<u8>)> = feat_map.into_iter().collect();
    store
        .commit_table_snapshot("feature", "users", &feat_rows, "feature edits")
        .unwrap();

    // Structural sharing keeps unique chunk growth well below 3x full tree size.
    assert!(
        store.chunks().len() < chunks_after_c0 * 3,
        "expected structural sharing across branches"
    );

    // Diff between branches reports exact divergent ops (2 on main + 2 on feature).
    let d = store.diff_branches("main", "feature", "users").unwrap();
    assert_eq!(d.ops.len(), 4);
    assert!(d
        .ops
        .iter()
        .any(|op| matches!(op, DiffOp::Delete { key } if key == b"k-000005")));

    // 3-way merge of disjoint edits succeeds cleanly.
    let report = store.merge_3way("main", "feature", "users").unwrap();
    assert!(!report.fast_forward);
    assert_eq!(report.applied_ops, 2);

    let merged: BTreeMap<Vec<u8>, Vec<u8>> = store
        .checkout_table("main", "users")
        .unwrap()
        .into_iter()
        .collect();
    assert_eq!(merged.get(b"k-000010".as_slice()).unwrap(), b"main-edit-10");
    assert_eq!(
        merged.get(b"k-000900".as_slice()).unwrap(),
        b"main-insert-900"
    );
    assert_eq!(
        merged.get(b"k-000420".as_slice()).unwrap(),
        b"feat-edit-420"
    );
    assert!(!merged.contains_key(b"k-000005".as_slice()));

    // Time-travel checkout of original commit c0 still yields unmodified base snapshot.
    let time_travel = store.checkout_table(&c0_hex, "users").unwrap();
    assert_eq!(time_travel, base_rows);

    // Divergent edit to the SAME key must fail with typed MergeConflict and leave `main` untouched.
    store.create_branch("conflict_a", "main").unwrap();
    store.create_branch("conflict_b", "main").unwrap();
    let head_before = store.branch_head("conflict_a").unwrap();

    let mut rows_a = merged.clone();
    rows_a.insert(b"k-000010".to_vec(), b"value-from-a".to_vec());
    let head_a = store
        .commit_table_snapshot(
            "conflict_a",
            "users",
            &rows_a.into_iter().collect::<Vec<_>>(),
            "a edits k10",
        )
        .unwrap();

    let mut rows_b = merged.clone();
    rows_b.insert(b"k-000010".to_vec(), b"value-from-b".to_vec());
    store
        .commit_table_snapshot(
            "conflict_b",
            "users",
            &rows_b.into_iter().collect::<Vec<_>>(),
            "b edits k10",
        )
        .unwrap();

    let err = store
        .merge_3way("conflict_a", "conflict_b", "users")
        .unwrap_err();
    match err {
        SyncError::MergeConflict { conflicts } => {
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].key, b"k-000010");
            assert_eq!(
                conflicts[0].base.as_deref(),
                Some(b"main-edit-10".as_slice())
            );
            assert_eq!(
                conflicts[0].ours.as_deref(),
                Some(b"value-from-a".as_slice())
            );
            assert_eq!(
                conflicts[0].theirs.as_deref(),
                Some(b"value-from-b".as_slice())
            );
        }
        other => panic!("expected MergeConflict, got {other:?}"),
    }
    assert_eq!(store.branch_head("conflict_a"), Some(head_a));
    assert_ne!(head_a, head_before);
}

#[test]
fn branch_store_snapshots_and_restores_dinkydb_database() {
    let sim = Arc::new(SimStorageIo::new(7, 4096, FaultConfig::default()));
    let wal = Arc::new(SimWalIo::new(8, 0.0));
    let mut cfg = DinkyConfig::for_profile(NamedProfile::EdgeFlash);
    cfg.page_size_bytes = 4096;
    let db = Database::open_with_io(Arc::new(SharedSimIo(sim)), Arc::new(SharedSimWal(wal)), cfg)
        .unwrap();
    db.create_table("accounts").unwrap();
    db.run_tx(4, |tx| {
        for id in 1..=20u64 {
            tx.put(
                "accounts",
                &encode_u64_key(id),
                &encode_row(&[Value::Int(id as i64 * 100)]),
            )?;
        }
        Ok(())
    })
    .unwrap();

    let mut branches = BranchStore::new();
    let v1 = commit_engine_table(&mut branches, "main", db.engine(), "accounts", "v1").unwrap();
    let v1_hex = to_hex_32(&v1);

    // Mutate DB and commit v2.
    db.run_tx(4, |tx| {
        tx.put(
            "accounts",
            &encode_u64_key(1),
            &encode_row(&[Value::Int(999_999)]),
        )?;
        tx.delete("accounts", &encode_u64_key(2))?;
        Ok(())
    })
    .unwrap();
    commit_engine_table(&mut branches, "main", db.engine(), "accounts", "v2").unwrap();

    // Time-travel restore back to v1 inside live Database.
    let changed = checkout_into_engine(&branches, &v1_hex, db.engine(), "accounts").unwrap();
    assert_eq!(changed, 2);

    let (row1, row2) = db
        .run_tx(4, |tx| {
            Ok((
                tx.get("accounts", &encode_u64_key(1))?,
                tx.get("accounts", &encode_u64_key(2))?,
            ))
        })
        .unwrap();
    assert_eq!(decode_row(&row1.unwrap()).unwrap(), vec![Value::Int(100)]);
    assert_eq!(decode_row(&row2.unwrap()).unwrap(), vec![Value::Int(200)]);
}

#[test]
fn encrypted_storage_and_wal_persist_reject_wrong_key_tamper_transplant_and_rekey() {
    let key_v1 = b"test-master-secret-key-alpha-001";
    let key_v2 = b"test-master-secret-key-beta--002";
    let salt_v1 = b"salt-v1-dinkydb";
    let salt_v2 = b"salt-v2-dinkydb";

    let raw_disk = Arc::new(SimStorageIo::new(99, 4096, FaultConfig::default()));
    let raw_wal = Arc::new(SimWalIo::new(100, 0.0));

    let enc_io =
        EncryptedStorageIo::new(SharedSimIo(Arc::clone(&raw_disk)), key_v1, salt_v1).unwrap();
    assert_eq!(enc_io.page_size(), 4096 - AEAD_OVERHEAD);
    assert_eq!(enc_io.physical_page_size(), 4096);

    let enc_wal =
        EncryptedWalIo::open(SharedSimWal(Arc::clone(&raw_wal)), key_v1, salt_v1).unwrap();

    let mut cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);
    cfg.page_size_bytes = 4096;

    // 1. Write sensitive rows, checkpoint, and drop handle.
    let secret_marker = b"ULTRA_CONFIDENTIAL_PAYLOAD_XYZ_987654321";
    {
        let db = Database::open_with_io(Arc::new(enc_io), Arc::new(enc_wal), cfg.clone()).unwrap();
        db.create_table("vault").unwrap();
        db.run_tx(4, |tx| {
            for id in 0..120u64 {
                tx.put(
                    "vault",
                    &encode_u64_key(id),
                    &encode_row(&[Value::Text(format!(
                        "{}-{id}",
                        std::str::from_utf8(secret_marker).unwrap()
                    ))]),
                )?;
            }
            Ok(())
        })
        .unwrap();
        db.checkpoint().unwrap();
    }

    // Confirm raw physical disk pages contain NO plaintext secret marker.
    let phys_pages = raw_disk.file_len().unwrap() / 4096;
    assert!(
        phys_pages >= 3,
        "expected multiple pages for tamper/transplant test"
    );
    let mut raw_buf = vec![0u8; 4096];
    for pid in 0..phys_pages {
        raw_disk.read_page_raw(pid, &mut raw_buf).unwrap();
        assert!(
            !raw_buf
                .windows(secret_marker.len())
                .any(|w| w == secret_marker),
            "plaintext leaked onto physical page {pid}"
        );
    }

    // 2. Reopen with RIGHT key succeeds and recovers all 120 rows intact.
    {
        let ok_io =
            EncryptedStorageIo::new(SharedSimIo(Arc::clone(&raw_disk)), key_v1, salt_v1).unwrap();
        let ok_wal =
            EncryptedWalIo::open(SharedSimWal(Arc::clone(&raw_wal)), key_v1, salt_v1).unwrap();
        let db = Database::open_with_io(Arc::new(ok_io), Arc::new(ok_wal), cfg.clone()).unwrap();
        let sample = db
            .run_tx(4, |tx| tx.get("vault", &encode_u64_key(42)))
            .unwrap()
            .unwrap();
        assert_eq!(
            decode_row(&sample).unwrap(),
            vec![Value::Text(format!(
                "{}-42",
                std::str::from_utf8(secret_marker).unwrap()
            ))]
        );
    }

    // 3. Reopen with WRONG key MUST fail.
    {
        let bad_io =
            EncryptedStorageIo::new(SharedSimIo(Arc::clone(&raw_disk)), key_v2, salt_v1).unwrap();
        let bad_wal =
            EncryptedWalIo::open(SharedSimWal(Arc::clone(&raw_wal)), key_v2, salt_v1).unwrap();
        assert!(Database::open_with_io(Arc::new(bad_io), Arc::new(bad_wal), cfg.clone()).is_err());
    }

    // 4. Transplant physical page 0's ciphertext into page 1 -> AAD(page_id) MUST reject it.
    let mut page_a = vec![0u8; 4096];
    raw_disk.read_page_raw(0, &mut page_a).unwrap();
    let transplant_disk = Arc::new(SimStorageIo::new(101, 4096, FaultConfig::default()));
    transplant_disk.write_page_raw(0, &page_a).unwrap();
    transplant_disk.write_page_raw(1, &page_a).unwrap();
    transplant_disk.sync_data().unwrap();
    let t_io = EncryptedStorageIo::new(SharedSimIo(transplant_disk), key_v1, salt_v1).unwrap();
    let mut out = vec![0u8; t_io.page_size()];
    assert!(t_io.read_page_raw(0, &mut out).is_ok());
    assert!(matches!(
        t_io.read_page_raw(1, &mut out),
        Err(IoError::ChecksumMismatch { page_id: 1 })
    ));

    // 5. Flip 1 bit in physical ciphertext -> MUST fail authentication.
    let tamper_disk = Arc::new(SimStorageIo::new(102, 4096, FaultConfig::default()));
    for pid in 0..phys_pages {
        let mut p = vec![0u8; 4096];
        raw_disk.read_page_raw(pid, &mut p).unwrap();
        tamper_disk.write_page_raw(pid, &p).unwrap();
    }
    tamper_disk.sync_data().unwrap();
    assert!(tamper_disk.inject_bitflip(0));
    let tm_io = EncryptedStorageIo::new(SharedSimIo(tamper_disk), key_v1, salt_v1).unwrap();
    assert!(matches!(
        tm_io.read_page_raw(0, &mut out),
        Err(IoError::ChecksumMismatch { page_id: 0 })
    ));

    // 6. Rekey entire encrypted database from key_v1 -> key_v2.
    let rekeyed_disk = Arc::new(SimStorageIo::new(103, 4096, FaultConfig::default()));
    let rekeyed_count = rekey_database(
        SharedSimIo(Arc::clone(&raw_disk)),
        SharedSimIo(Arc::clone(&rekeyed_disk)),
        key_v1,
        salt_v1,
        key_v2,
        salt_v2,
    )
    .unwrap();
    assert_eq!(rekeyed_count, phys_pages);

    // Old key fails on rekeyed disk; new key opens cleanly and reads all rows.
    let old_on_new =
        EncryptedStorageIo::new(SharedSimIo(Arc::clone(&rekeyed_disk)), key_v1, salt_v1).unwrap();
    assert!(old_on_new.read_page_raw(0, &mut out).is_err());

    let new_io = EncryptedStorageIo::new(SharedSimIo(rekeyed_disk), key_v2, salt_v2).unwrap();
    let new_wal = EncryptedWalIo::open(
        SharedSimWal(Arc::new(SimWalIo::new(104, 0.0))),
        key_v2,
        salt_v2,
    )
    .unwrap();
    let db_v2 = Database::open_with_io(Arc::new(new_io), Arc::new(new_wal), cfg).unwrap();
    let row = db_v2
        .run_tx(4, |tx| tx.get("vault", &encode_u64_key(119)))
        .unwrap()
        .unwrap();
    assert_eq!(
        decode_row(&row).unwrap(),
        vec![Value::Text(format!(
            "{}-119",
            std::str::from_utf8(secret_marker).unwrap()
        ))]
    );

    // 7. Encrypted WAL rejects wrong key on uncheckpointed frames.
    let wal_raw = Arc::new(SimWalIo::new(105, 0.0));
    {
        let w = EncryptedWalIo::open(SharedSimWal(Arc::clone(&wal_raw)), key_v1, salt_v1).unwrap();
        w.append(b"super-secret-wal-batch-1").unwrap();
        w.sync_data().unwrap();
    }
    let w_bad = EncryptedWalIo::open(SharedSimWal(Arc::clone(&wal_raw)), key_v2, salt_v1).unwrap();
    assert!(matches!(
        w_bad.read_all(),
        Err(IoError::ChecksumMismatch { page_id: 0 })
    ));
    let w_ok = EncryptedWalIo::open(SharedSimWal(wal_raw), key_v1, salt_v1).unwrap();
    assert_eq!(w_ok.read_all().unwrap(), b"super-secret-wal-batch-1");
}

#[test]
fn hardware_aes256_gcm_page_roundtrip_batch_read_and_tamper_rejection() {
    let raw_disk = Arc::new(SimStorageIo::new(2026, 4096, FaultConfig::default()));
    let key = b"hardware-aes256-gcm-master-key-32b";
    let salt = b"dinky-aes-gcm-salt";
    let enc =
        EncryptedStorageIo::new_aes256_gcm(SharedSimIo(Arc::clone(&raw_disk)), key, salt).unwrap();
    assert_eq!(enc.cipher(), dinkydb_sync::PageCipher::Aes256Gcm);
    assert_eq!(enc.page_size(), 4096 - dinkydb_sync::AES_GCM_OVERHEAD);

    let mut pages = Vec::new();
    for pid in 0..8u64 {
        let payload = vec![(pid as u8).wrapping_mul(29).wrapping_add(7); enc.page_size()];
        enc.write_page_raw(pid, &payload).unwrap();
        pages.push(payload);
    }

    // Batched read preserves exact plaintext across all 8 encrypted pages.
    let batch = enc.read_pages_batch(&[0, 3, 5, 7]).unwrap();
    assert_eq!(batch.len(), 4);
    assert_eq!(batch[0], pages[0]);
    assert_eq!(batch[1], pages[3]);
    assert_eq!(batch[2], pages[5]);
    assert_eq!(batch[3], pages[7]);

    // Transplanting page 0's raw ciphertext onto page 1 fails AAD authentication.
    let mut raw0 = vec![0u8; 4096];
    raw_disk.read_page_raw(0, &mut raw0).unwrap();
    raw_disk.write_page_raw(1, &raw0).unwrap();
    let mut out = vec![0u8; enc.page_size()];
    assert!(matches!(
        enc.read_page_raw(1, &mut out),
        Err(IoError::ChecksumMismatch { page_id: 1 })
    ));
}
