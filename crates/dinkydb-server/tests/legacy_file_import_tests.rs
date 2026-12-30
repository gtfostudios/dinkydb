#![cfg(feature = "legacy-file-import")]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dinkydb::{decode_row, encode_u64_key, Database, DinkyConfig, NamedProfile, Value};
use dinkydb_server::{convert_from_legacy_file, convert_to_legacy_file};
use rusqlite::{params, Connection};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("dky-mig-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn sqlite_to_dinky_to_sqlite_lossless_roundtrip() {
    let dir = TempDir::new("roundtrip");
    let src_sqlite = dir.path().join("source.sqlite");
    let dinky_path = dir.path().join("migrated.dinky");
    let dst_sqlite = dir.path().join("roundtrip.sqlite");

    // 1. Seed a real SQLite database with multiple tables, NULLs, ints, floats, UTF-8 text,
    //    blobs, >512 rows (multi-batch commit), and a WITHOUT ROWID table.
    const LOG_ROWS: i64 = 640;
    {
        let mut conn = Connection::open(&src_sqlite).unwrap();
        conn.execute_batch(
            "CREATE TABLE records (
                id INTEGER PRIMARY KEY,
                flag INTEGER,
                ratio REAL,
                label TEXT,
                payload BLOB
            );
            CREATE TABLE kv_compact (
                k TEXT PRIMARY KEY,
                v TEXT
            ) WITHOUT ROWID;",
        )
        .unwrap();

        let tx = conn.transaction().unwrap();
        {
            let mut stmt = tx
                .prepare("INSERT INTO records (id, flag, ratio, label, payload) VALUES (?1, ?2, ?3, ?4, ?5)")
                .unwrap();
            for i in 1..=LOG_ROWS {
                let flag: Option<i64> = if i % 7 == 0 { None } else { Some(i * 3 - 5) };
                let ratio: Option<f64> = if i % 11 == 0 {
                    None
                } else {
                    Some((i as f64) * 0.125)
                };
                let label: Option<String> = if i % 13 == 0 {
                    None
                } else {
                    Some(format!("node-{i}-caf\u{00E9}"))
                };
                let blob: Option<Vec<u8>> = if i % 5 == 0 {
                    None
                } else {
                    Some(vec![(i & 0xFF) as u8, ((i >> 8) & 0xFF) as u8, 0xAB])
                };
                stmt.execute(params![i, flag, ratio, label, blob]).unwrap();
            }
        }
        {
            let mut stmt = tx
                .prepare("INSERT INTO kv_compact (k, v) VALUES (?1, ?2)")
                .unwrap();
            for i in 0..12 {
                stmt.execute(params![format!("key-{i:02}"), format!("val-{i:02}")])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    }

    let cfg = DinkyConfig::for_profile(NamedProfile::HtapFast);

    // 2. Migrate legacy file -> .dinky.
    let import_report = convert_from_legacy_file(&src_sqlite, &dinky_path, cfg.clone()).unwrap();
    assert_eq!(import_report.tables, 2);
    assert_eq!(import_report.total_rows, (LOG_ROWS as u64) + 12);
    assert!(import_report.source_bytes > 0);
    assert!(import_report.dinky_bytes > 0);

    // 3. Verify every table and decoded row directly inside .dinky.
    {
        let db = Database::open(&dinky_path, cfg.clone()).unwrap();
        let mut tables = db.table_names();
        tables.sort();
        assert_eq!(tables, vec!["kv_compact", "records"]);

        for i in 1..=LOG_ROWS {
            let raw = db
                .run_tx(4, |tx| tx.get("records", &encode_u64_key(i as u64)))
                .unwrap()
                .expect("record row present");
            let vals = decode_row(&raw).unwrap();
            assert_eq!(vals.len(), 5);
            assert_eq!(vals[0], Value::Int(i));
            assert_eq!(
                vals[1],
                if i % 7 == 0 {
                    Value::Null
                } else {
                    Value::Int(i * 3 - 5)
                }
            );
            assert_eq!(
                vals[2],
                if i % 11 == 0 {
                    Value::Null
                } else {
                    Value::Float((i as f64) * 0.125)
                }
            );
            assert_eq!(
                vals[3],
                if i % 13 == 0 {
                    Value::Null
                } else {
                    Value::Text(format!("node-{i}-caf\u{00E9}"))
                }
            );
            assert_eq!(
                vals[4],
                if i % 5 == 0 {
                    Value::Null
                } else {
                    Value::Blob(vec![(i & 0xFF) as u8, ((i >> 8) & 0xFF) as u8, 0xAB])
                }
            );
        }

        let kv_rows = db
            .run_tx(4, |tx| {
                tx.scan_range("kv_compact", &encode_u64_key(0), &encode_u64_key(100))
            })
            .unwrap();
        assert_eq!(kv_rows.len(), 12);
    }

    // 4. Export .dinky -> clean legacy file.
    let export_report = convert_to_legacy_file(&dinky_path, &dst_sqlite, cfg).unwrap();
    assert_eq!(export_report.tables, 2);
    assert_eq!(export_report.total_rows, (LOG_ROWS as u64) + 12);
    assert!(export_report.source_bytes > 0);
    assert!(export_report.dinky_bytes > 0);

    // 5. Verify roundtripped SQLite database decodes identically to original source data.
    let out_conn = Connection::open(&dst_sqlite).unwrap();
    let rec_count: i64 = out_conn
        .query_row("SELECT COUNT(*) FROM records", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rec_count, LOG_ROWS);

    let mut stmt = out_conn
        .prepare("SELECT _rowid, row_data FROM records ORDER BY _rowid")
        .unwrap();
    let mut rows = stmt.query([]).unwrap();
    let mut checked = 0i64;
    while let Some(row) = rows.next().unwrap() {
        let rowid: i64 = row.get(0).unwrap();
        let data: Vec<u8> = row.get(1).unwrap();
        checked += 1;
        assert_eq!(rowid, checked);
        let vals = decode_row(&data).unwrap();
        assert_eq!(vals[0], Value::Int(rowid));
        assert_eq!(
            vals[1],
            if rowid % 7 == 0 {
                Value::Null
            } else {
                Value::Int(rowid * 3 - 5)
            }
        );
        assert_eq!(
            vals[4],
            if rowid % 5 == 0 {
                Value::Null
            } else {
                Value::Blob(vec![
                    (rowid & 0xFF) as u8,
                    ((rowid >> 8) & 0xFF) as u8,
                    0xAB,
                ])
            }
        );
    }
    assert_eq!(checked, LOG_ROWS);

    let kv_count: i64 = out_conn
        .query_row("SELECT COUNT(*) FROM kv_compact", [], |r| r.get(0))
        .unwrap();
    assert_eq!(kv_count, 12);
}
