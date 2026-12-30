//! Milestone A tests for `dinkydb-exec`:
//! - Persistent `"_dinky_catalog"` recovery across full close/reopen (tables, rows, `next_rowid`,
//!   secondary indexes, triggers, standard & incremental `LIVE VIEW`s, and R-Tree virtual tables).
//! - Persistent B+Tree secondary indexes (`"_dinky_idx_<name>"`), `UNIQUE` enforcement,
//!   transactional `INSERT`/`UPDATE`/`DELETE` maintenance, and `EXPLAIN [IndexScan]` parity.
//! - Direct SQL `CREATE INDEX ... USING vamana | bm25` pushdown, persistence across reopen,
//!   incremental maintenance, `EXPLAIN [VamanaIndexScan]` / `[Bm25IndexScan]`, and exact top-K parity.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dinkydb_core::{
    decode_u64_key, encode_row, encode_u64_key, DinkyConfig, IsolationMode, NamedProfile,
    StorageEngine, Value,
};
use dinkydb_io::{PosixFileIo, PosixWalIo};
use dinkydb_search::encode_vector_value;

use crate::{ExecError, ExecResult, QueryEngine, CATALOG_TABLE};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct PersistentDir {
    dir: PathBuf,
}

impl PersistentDir {
    fn new(label: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dinkydb_exec_cat_test_{label}_{}_{}",
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self { dir }
    }

    fn db_path(&self) -> PathBuf {
        self.dir.join("store.dinky")
    }

    fn wal_path(&self) -> PathBuf {
        self.dir.join("store.wal")
    }

    fn open_storage(&self) -> Arc<StorageEngine> {
        open_storage_at(&self.db_path(), &self.wal_path())
    }

    fn open_storage_ro(&self) -> Arc<StorageEngine> {
        let cfg = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
        let io =
            Arc::new(PosixFileIo::open_read_only(&self.db_path(), cfg.page_size_bytes).unwrap());
        let wal_io = Arc::new(PosixWalIo::open_read_only(&self.wal_path()).unwrap());
        StorageEngine::open_read_only(io, wal_io, cfg).unwrap()
    }
}

impl Drop for PersistentDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn open_storage_at(db_path: &Path, wal_path: &Path) -> Arc<StorageEngine> {
    let cfg = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
    let io = Arc::new(PosixFileIo::open(db_path, cfg.page_size_bytes).unwrap());
    let wal_io = Arc::new(PosixWalIo::open(wal_path).unwrap());
    StorageEngine::open(io, wal_io, cfg).unwrap()
}

fn unwrap_rows(res: ExecResult) -> (Vec<String>, Vec<Vec<Value>>) {
    match res {
        ExecResult::Rows { columns, rows } => (columns, rows),
        other => panic!("expected ExecResult::Rows, got {other:?}"),
    }
}

fn unwrap_explain(res: ExecResult) -> String {
    match res {
        ExecResult::Explain(s) => s,
        other => panic!("expected ExecResult::Explain, got {other:?}"),
    }
}

#[test]
fn catalog_persistence_full_close_reopen_tables_rowids_triggers_views_rtree() {
    let dir = PersistentDir::new("full_catalog_reopen");

    // 1. First session: create tables (with and without PK), indexes, triggers, views,
    //    LIVE VIEW, and R-Tree virtual table; populate rows and advance `next_rowid`.
    {
        let storage = dir.open_storage();
        let engine = QueryEngine::new(Arc::clone(&storage));

        engine
            .execute_sql(
                "CREATE TABLE users (
                    id INT PRIMARY KEY,
                    email TEXT NOT NULL,
                    age INT NOT NULL
                ) STRICT;
                CREATE TABLE audit_log (
                    user_id INT NOT NULL,
                    note TEXT NOT NULL
                ) STRICT;
                CREATE TABLE events_log (
                    kind TEXT NOT NULL,
                    weight INT NOT NULL
                ) STRICT;
                CREATE UNIQUE INDEX idx_users_email ON users (email);
                CREATE INDEX idx_users_age ON users (age);
                CREATE VIEW adult_users AS SELECT id, email FROM users WHERE age >= 18;
                CREATE LIVE VIEW event_totals AS
                    SELECT kind, COUNT(*) AS cnt, SUM(weight) AS total_w
                    FROM events_log
                    GROUP BY kind;
                CREATE TRIGGER trg_user_audit AFTER INSERT ON users FOR EACH ROW BEGIN
                    INSERT INTO audit_log (user_id, note) VALUES (NEW.id, 'created');
                END;
                CREATE VIRTUAL TABLE regions USING rtree(id, min_x, max_x, min_y, max_y);",
            )
            .unwrap();

        engine
            .execute_sql(
                "INSERT INTO users VALUES (1, 'alice@example.org', 29), (2, 'bob@example.org', 16);
                 INSERT INTO events_log VALUES ('click', 10), ('click', 20), ('view', 5);
                 DELETE FROM events_log WHERE kind = 'view';
                 INSERT INTO regions VALUES (10, 0.0, 10.0, 0.0, 10.0), (20, 50.0, 60.0, 50.0, 60.0);",
            )
            .unwrap();

        assert!(storage.table_names().iter().any(|t| t == CATALOG_TABLE));
        assert!(storage
            .table_names()
            .iter()
            .any(|t| t == "_dinky_idx_idx_users_email"));
    }

    // 2. Reopen from WAL (uncheckpointed) and verify complete schema + data + state recovery!
    {
        let storage = dir.open_storage();
        let engine = QueryEngine::new(Arc::clone(&storage));

        // 2a. Base rows + standard view + secondary index scan survive reopen.
        let plan_email = unwrap_explain(
            engine
                .execute_sql("EXPLAIN SELECT id FROM users WHERE email = 'alice@example.org';")
                .unwrap(),
        );
        assert!(
            plan_email.contains("[IndexScan idx_users_email]"),
            "expected IndexScan after reopen, got:\n{plan_email}"
        );
        let (_, email_rows) = unwrap_rows(
            engine
                .execute_sql("SELECT id FROM users WHERE email = 'alice@example.org';")
                .unwrap(),
        );
        assert_eq!(email_rows, vec![vec![Value::Int(1)]]);

        let (_, view_rows) = unwrap_rows(
            engine
                .execute_sql("SELECT id, email FROM adult_users;")
                .unwrap(),
        );
        assert_eq!(
            view_rows,
            vec![vec![Value::Int(1), Value::Text("alice@example.org".into())]]
        );

        // 2b. LIVE VIEW re-seeded from persisted rows and routes to [LiveView].
        let lv_plan = unwrap_explain(
            engine
                .execute_sql("EXPLAIN SELECT * FROM event_totals;")
                .unwrap(),
        );
        assert!(
            lv_plan.contains("[LiveView]"),
            "expected [LiveView] after reopen, got:\n{lv_plan}"
        );
        let (_, lv_rows) = unwrap_rows(
            engine
                .execute_sql("SELECT kind, cnt, total_w FROM event_totals ORDER BY kind;")
                .unwrap(),
        );
        assert_eq!(
            lv_rows,
            vec![vec![
                Value::Text("click".into()),
                Value::Int(2),
                Value::Int(30)
            ]]
        );

        // 2c. R-Tree virtual table rebuilt from persisted rows and still accelerates overlap queries.
        let rt_plan = unwrap_explain(
            engine
                .execute_sql(
                    "EXPLAIN SELECT id FROM regions
                     WHERE max_x >= 5.0 AND min_x <= 15.0 AND max_y >= 5.0 AND min_y <= 15.0;",
                )
                .unwrap(),
        );
        assert!(
            rt_plan.contains("[RTreeOverlap]"),
            "expected [RTreeOverlap] after reopen, got:\n{rt_plan}"
        );
        let (_, rt_rows) = unwrap_rows(
            engine
                .execute_sql(
                    "SELECT id FROM regions
                     WHERE max_x >= 5.0 AND min_x <= 15.0 AND max_y >= 5.0 AND min_y <= 15.0;",
                )
                .unwrap(),
        );
        assert_eq!(rt_rows, vec![vec![Value::Int(10)]]);

        // 2d. `next_rowid` persisted across reopen (row 3 was deleted; next insert MUST get rowid 4!).
        engine
            .execute_sql("INSERT INTO events_log VALUES ('click', 7);")
            .unwrap();
        let mut ro = storage.begin(IsolationMode::Si);
        let raw_keys: Vec<u64> = ro
            .scan_range("events_log", &[], &[0xFF; 64])
            .unwrap()
            .into_iter()
            .filter_map(|(k, _)| decode_u64_key(&k))
            .collect();
        ro.rollback();
        assert_eq!(raw_keys, vec![1, 2, 4]);

        // Verify LIVE VIEW also incrementally updated on post-reopen INSERT.
        let (_, lv_after) = unwrap_rows(
            engine
                .execute_sql("SELECT cnt, total_w FROM event_totals WHERE kind = 'click';")
                .unwrap(),
        );
        assert_eq!(lv_after, vec![vec![Value::Int(3), Value::Int(37)]]);

        // 2e. Trigger restored and fires after reopen!
        engine
            .execute_sql("INSERT INTO users VALUES (3, 'carol@example.org', 35);")
            .unwrap();
        let (_, audit_rows) = unwrap_rows(
            engine
                .execute_sql("SELECT user_id, note FROM audit_log ORDER BY user_id;")
                .unwrap(),
        );
        assert_eq!(
            audit_rows,
            vec![
                vec![Value::Int(1), Value::Text("created".into())],
                vec![Value::Int(2), Value::Text("created".into())],
                vec![Value::Int(3), Value::Text("created".into())],
            ]
        );

        // 2f. Inject a direct storage row with higher PK key (50) and checkpoint to verify
        //     reopen checks actual max PK key if higher than persisted `next_rowid`.
        let mut tx = storage.begin(IsolationMode::Si);
        tx.put(
            "events_log",
            &encode_u64_key(50),
            &encode_row(&[Value::Text("seed".into()), Value::Int(1)]),
        )
        .unwrap();
        tx.commit().unwrap();
        storage.checkpoint().unwrap();
    }

    // 3. Reopen after checkpoint: verify max PK key check bumped `next_rowid` >= 50,
    //    test read-only open, and test DROP cleanup in `_dinky_catalog`.
    {
        let ro_storage = dir.open_storage_ro();
        let ro_engine = QueryEngine::new(Arc::clone(&ro_storage));
        let (_, ro_users) = unwrap_rows(
            ro_engine
                .execute_sql("SELECT COUNT(*) FROM users;")
                .unwrap(),
        );
        assert_eq!(ro_users, vec![vec![Value::Int(3)]]);
    }

    {
        let storage = dir.open_storage();
        let engine = QueryEngine::new(Arc::clone(&storage));

        engine
            .execute_sql("INSERT INTO events_log VALUES ('post_bump', 9);")
            .unwrap();
        let mut ro = storage.begin(IsolationMode::Si);
        let raw_keys: Vec<u64> = ro
            .scan_range("events_log", &[], &[0xFF; 64])
            .unwrap()
            .into_iter()
            .filter_map(|(k, _)| decode_u64_key(&k))
            .collect();
        ro.rollback();
        assert_eq!(raw_keys, vec![1, 2, 4, 50, 51]);

        // Cleanly DROP index, trigger, views, and table.
        engine
            .execute_sql(
                "DROP INDEX idx_users_age;
                 DROP TRIGGER trg_user_audit;
                 DROP LIVE VIEW event_totals;
                 DROP VIEW adult_users;
                 DROP TABLE regions;",
            )
            .unwrap();
        storage.checkpoint().unwrap();
    }

    // 4. Reopen after DROPs: verify dropped catalog items stay gone and never resurrect.
    {
        let storage = dir.open_storage();
        let engine = QueryEngine::new(Arc::clone(&storage));

        assert!(engine.execute_sql("SELECT * FROM adult_users;").is_err());
        assert!(engine.execute_sql("SELECT * FROM event_totals;").is_err());
        assert!(engine.execute_sql("SELECT * FROM regions;").is_err());

        let plan_age = unwrap_explain(
            engine
                .execute_sql("EXPLAIN SELECT id FROM users WHERE age = 29;")
                .unwrap(),
        );
        assert!(
            !plan_age.contains("[IndexScan idx_users_age]"),
            "dropped index should not be planned after reopen:\n{plan_age}"
        );

        // Trigger was dropped, so inserting user 4 must NOT append to audit_log.
        engine
            .execute_sql("INSERT INTO users VALUES (4, 'dave@example.org', 40);")
            .unwrap();
        let (_, audit_cnt) = unwrap_rows(
            engine
                .execute_sql("SELECT COUNT(*) FROM audit_log;")
                .unwrap(),
        );
        assert_eq!(audit_cnt, vec![vec![Value::Int(3)]]);
    }
}

#[test]
fn btree_secondary_index_unique_dml_maintenance_and_explain_parity() {
    let dir = PersistentDir::new("btree_secondary_idx");

    {
        let storage = dir.open_storage();
        let engine = QueryEngine::new(Arc::clone(&storage));

        engine
            .execute_sql(
                "CREATE TABLE products (
                    id INT PRIMARY KEY,
                    sku TEXT,
                    category TEXT NOT NULL,
                    price INT NOT NULL,
                    rating FLOAT NOT NULL
                ) STRICT;",
            )
            .unwrap();

        // Populate initial rows BEFORE index creation (tests backfill + duplicate check).
        engine
            .execute_sql(
                "INSERT INTO products VALUES
                    (1, 'SKU-A', 'books', 15, 4.5),
                    (2, 'SKU-B', 'books', 40, 3.2),
                    (3, 'SKU-C', 'books', 25, 4.9),
                    (4, 'SKU-D', 'tools', 120, -1.5),
                    (5, 'SKU-E', 'tools', 60, 2.0),
                    (6, NULL, 'misc', 10, 0.0),
                    (7, NULL, 'misc', 20, 1.0);",
            )
            .unwrap();

        // Duplicate existing values must reject UNIQUE index creation cleanly.
        let dup_idx = engine.execute_sql("CREATE UNIQUE INDEX idx_bad_cat ON products (category);");
        assert!(matches!(dup_idx, Err(ExecError::Constraint(_))));

        // Multiple NULLs are distinct in SQL UNIQUE indexes and MUST be permitted.
        engine
            .execute_sql(
                "CREATE UNIQUE INDEX idx_prod_sku ON products (sku);
                 CREATE INDEX idx_prod_cat_price ON products (category ASC, price DESC);
                 CREATE INDEX idx_prod_rating ON products (rating);",
            )
            .unwrap();

        // Backing B+Tree index tables must exist in StorageEngine.
        let tbls = storage.table_names();
        assert!(tbls.iter().any(|t| t == "_dinky_idx_idx_prod_sku"));
        assert!(tbls.iter().any(|t| t == "_dinky_idx_idx_prod_cat_price"));
        assert!(tbls.iter().any(|t| t == "_dinky_idx_idx_prod_rating"));

        // 1. UNIQUE enforcement on INSERT and UPDATE.
        let dup_ins =
            engine.execute_sql("INSERT INTO products VALUES (8, 'SKU-A', 'books', 99, 5.0);");
        assert!(matches!(dup_ins, Err(ExecError::Constraint(_))));

        let dup_upd = engine.execute_sql("UPDATE products SET sku = 'SKU-B' WHERE id = 1;");
        assert!(matches!(dup_upd, Err(ExecError::Constraint(_))));

        // Verify failed writes did not corrupt index lookups.
        let (_, check_b) = unwrap_rows(
            engine
                .execute_sql("SELECT id FROM products WHERE sku = 'SKU-B';")
                .unwrap(),
        );
        assert_eq!(check_b, vec![vec![Value::Int(2)]]);

        // 2. Transactional INSERT, ON CONFLICT DO UPDATE, UPDATE, and DELETE index maintenance.
        engine
            .execute_sql("INSERT INTO products VALUES (8, 'SKU-F', 'books', 30, 4.1);")
            .unwrap();
        engine
            .execute_sql(
                "INSERT INTO products VALUES (99, 'SKU-F', 'books', 35, 4.8)
                 ON CONFLICT (sku) DO UPDATE SET price = excluded.price, rating = excluded.rating;",
            )
            .unwrap();
        engine
            .execute_sql("UPDATE products SET sku = 'SKU-B2', price = 45 WHERE id = 2;")
            .unwrap();
        engine
            .execute_sql("DELETE FROM products WHERE id = 1;")
            .unwrap();
        // Deleted SKU-A can now be reused!
        engine
            .execute_sql("INSERT INTO products VALUES (9, 'SKU-A', 'tools', 80, 3.8);")
            .unwrap();

        // Explicit transaction rollback must undo secondary index mutations cleanly.
        engine.execute_sql("BEGIN SI;").unwrap();
        engine
            .execute_sql("INSERT INTO products VALUES (10, 'SKU-TEMP', 'books', 55, 5.0);")
            .unwrap();
        let (_, in_tx) = unwrap_rows(
            engine
                .execute_sql("SELECT id FROM products WHERE sku = 'SKU-TEMP';")
                .unwrap(),
        );
        assert_eq!(in_tx, vec![vec![Value::Int(10)]]);
        engine.execute_sql("ROLLBACK;").unwrap();
        let (_, after_rb) = unwrap_rows(
            engine
                .execute_sql("SELECT id FROM products WHERE sku = 'SKU-TEMP';")
                .unwrap(),
        );
        assert!(after_rb.is_empty());

        // 3. Verify EXPLAIN chooses [IndexScan <name>] for equality, prefix, BETWEEN, and strict bounds.
        let queries = [
            (
                "SELECT id, price FROM products WHERE sku = 'SKU-B2' ORDER BY id;",
                "[IndexScan idx_prod_sku]",
            ),
            (
                "SELECT id, price FROM products WHERE category = 'books' ORDER BY id;",
                "[IndexScan idx_prod_cat_price]",
            ),
            (
                "SELECT id, price FROM products WHERE category = 'books' AND price BETWEEN 25 AND 45 ORDER BY id;",
                "[IndexScan idx_prod_cat_price]",
            ),
            (
                "SELECT id, price FROM products WHERE category = 'books' AND price > 25 AND price < 45 ORDER BY id;",
                "[IndexScan idx_prod_cat_price]",
            ),
            (
                "SELECT id, rating FROM products WHERE rating BETWEEN -2.0 AND 2.5 ORDER BY id;",
                "[IndexScan idx_prod_rating]",
            ),
            (
                "SELECT id FROM products WHERE rating BETWEEN 10.0 AND 1.0 ORDER BY id;",
                "[IndexScan idx_prod_rating]",
            ),
        ];

        let mut indexed_results = Vec::new();
        for (sql, expected_tag) in &queries {
            let plan = unwrap_explain(engine.execute_sql(&format!("EXPLAIN {sql}")).unwrap());
            assert!(
                plan.contains(expected_tag),
                "expected {expected_tag} for `{sql}`, got:\n{plan}"
            );
            let (_, rows) = unwrap_rows(engine.execute_sql(sql).unwrap());
            indexed_results.push(rows);
        }

        // Also check parameterized IndexScan (`$1`).
        let (_, param_rows) = unwrap_rows(
            engine
                .execute_sql_with_params(
                    "SELECT id, price FROM products WHERE sku = $1;",
                    &[Value::Text("SKU-F".into())],
                )
                .unwrap(),
        );
        assert_eq!(param_rows, vec![vec![Value::Int(8), Value::Int(35)]]);

        // 4. Close and reopen: verify persistent B+Tree indexes still serve exact identical results.
        storage.checkpoint().unwrap();
        drop(engine);
        drop(storage);

        let storage2 = dir.open_storage();
        let engine2 = QueryEngine::new(Arc::clone(&storage2));
        for ((sql, expected_tag), expected_rows) in queries.iter().zip(indexed_results.iter()) {
            let plan = unwrap_explain(engine2.execute_sql(&format!("EXPLAIN {sql}")).unwrap());
            assert!(
                plan.contains(expected_tag),
                "expected {expected_tag} after reopen for `{sql}`, got:\n{plan}"
            );
            let (_, rows) = unwrap_rows(engine2.execute_sql(sql).unwrap());
            assert_eq!(&rows, expected_rows, "reopen mismatch for `{sql}`");
        }

        // 5. Drop all secondary indexes and assert 100% parity against full SeqScan!
        engine2
            .execute_sql(
                "DROP INDEX idx_prod_sku;
                 DROP INDEX idx_prod_cat_price;
                 DROP INDEX idx_prod_rating;",
            )
            .unwrap();
        assert!(!storage2
            .table_names()
            .iter()
            .any(|t| t == "_dinky_idx_idx_prod_sku"));

        for ((sql, _), indexed_rows) in queries.iter().zip(indexed_results.iter()) {
            let plan = unwrap_explain(engine2.execute_sql(&format!("EXPLAIN {sql}")).unwrap());
            assert!(
                plan.contains("SeqScan"),
                "expected SeqScan after DROP INDEX for `{sql}`, got:\n{plan}"
            );
            let (_, full_scan_rows) = unwrap_rows(engine2.execute_sql(sql).unwrap());
            assert_eq!(
                indexed_rows, &full_scan_rows,
                "IndexScan vs SeqScan parity mismatch for `{sql}`"
            );
        }
    }
}

#[test]
fn vamana_and_bm25_index_pushdown_reopen_dml_and_exact_topk_parity() {
    let dir = PersistentDir::new("vamana_bm25_pushdown");

    let docs: Vec<(i64, &str, Option<&str>, [f32; 4])> = vec![
        (
            1,
            "systems",
            Some("Rust embedded database storage engine with btree pages and write ahead log."),
            [10.0, 0.0, 0.0, 0.0], // Unnormalized! Cosine=1.0 to [1,0,0,0], large L2 distance.
        ),
        (
            2,
            "systems",
            Some("Btree storage engine checkpointing with wal recovery and mvcc snapshots."),
            [0.85, 0.50, 0.0, 0.0],
        ),
        (
            3,
            "systems",
            Some("Rust async runtime scheduler and lock free queues for servers."),
            [0.95, 0.15, 0.05, 0.0],
        ),
        (
            4,
            "search",
            Some("Vamana graph nearest neighbor vector search with quantization."),
            [0.0, 1.0, 0.0, 0.0],
        ),
        (
            5,
            "search",
            Some("Block max wand bm25 inverted index ranking for fast text retrieval."),
            [0.10, 0.90, 0.20, 0.0],
        ),
        (
            6,
            "network",
            Some("Recursive dns resolver cache with encrypted upstream transport."),
            [0.0, 0.0, 1.0, 0.0],
        ),
        (
            7,
            "systems",
            Some("Storage engine compaction using columnar pax blocks and range filters."),
            [0.52, 0.48, 0.0, 0.0], // Closest by L2 to [0.5, 0.5, 0.0, 0.0]
        ),
        (
            8,
            "network",
            Some("Rust network firewall packet filter and rate limiter."),
            [0.50, 0.55, 0.02, 0.0],
        ),
        (
            9,
            "systems",
            Some("Distributed consensus raft protocol and replicated storage log."),
            [0.30, 0.30, 0.80, 0.10],
        ),
        (
            10,
            "misc",
            None, // NULL body must be skipped cleanly by BM25 index
            [0.0, 0.0, 0.0, 1.0],
        ),
        (
            11,
            "systems",
            Some("Rust database query optimizer with cost based join ordering."),
            [0.70, 0.20, 0.10, 0.0],
        ),
        (
            12,
            "search",
            Some("Hybrid search combining vector cosine similarity and bm25 lexical match."),
            [0.25, 0.75, 0.15, 0.05],
        ),
    ];

    let q_cos = "SELECT id, topic FROM articles
                 ORDER BY vec_cosine(embedding, '[1.0, 0.0, 0.0, 0.0]') DESC, id ASC
                 LIMIT 4;";
    let q_l2 = "SELECT id, topic FROM articles
                ORDER BY vec_l2(embedding, '[0.5, 0.5, 0.0, 0.0]') ASC, id ASC
                LIMIT 4;";
    let q_l2_sq = "SELECT id FROM articles
                   ORDER BY vec_l2_sq(embedding, '[0.5, 0.5, 0.0, 0.0]') ASC, id ASC
                   LIMIT 3;";
    let q_cos_alias_filter = "SELECT id, vec_cosine(embedding, '[1.0, 0.0, 0.0, 0.0]') AS sim
                              FROM articles
                              WHERE topic = 'systems'
                              ORDER BY sim DESC, id ASC
                              LIMIT 3;";
    let q_bm25_where = "SELECT id, topic FROM articles
                        WHERE bm25_match(body, 'rust storage engine') > 0
                        ORDER BY bm25_match(body, 'rust storage engine') DESC, id ASC
                        LIMIT 4;";
    let q_bm25_no_where = "SELECT id FROM articles
                           ORDER BY bm25_match(body, 'storage engine btree') DESC, id ASC
                           LIMIT 3;";
    let q_bm25_nulls_last = "SELECT id FROM articles
                             ORDER BY bm25_match(body, 'storage engine btree') DESC NULLS LAST, id ASC
                             LIMIT 3;";
    let q_bm25_filtered = "SELECT id, bm25_match(body, 'rust database') AS score
                           FROM articles
                           WHERE topic = 'systems' AND bm25_match(body, 'rust database') > 0
                           ORDER BY bm25_match(body, 'rust database') DESC, id ASC
                           LIMIT 3;";

    let baseline_cos;
    let baseline_l2;
    let baseline_l2_sq;
    let baseline_cos_alias;
    let baseline_bm25_where;
    let baseline_bm25_no_where;
    let baseline_bm25_nulls_last;
    let baseline_bm25_filtered;

    {
        let storage = dir.open_storage();
        let engine = QueryEngine::new(Arc::clone(&storage));

        engine
            .execute_sql(
                "CREATE TABLE articles (
                    id INT PRIMARY KEY,
                    topic TEXT NOT NULL,
                    body TEXT,
                    embedding VECTOR(4) NOT NULL
                ) STRICT;",
            )
            .unwrap();

        for (id, topic, body, vec) in &docs {
            engine
                .execute_sql_with_params(
                    "INSERT INTO articles VALUES ($1, $2, $3, $4);",
                    &[
                        Value::Int(*id),
                        Value::Text((*topic).into()),
                        body.map(|s| Value::Text(s.into())).unwrap_or(Value::Null),
                        encode_vector_value(vec),
                    ],
                )
                .unwrap();
        }

        // 1. Capture exact full-scan SQL baselines BEFORE creating Vamana/BM25 indexes.
        baseline_cos = unwrap_rows(engine.execute_sql(q_cos).unwrap()).1;
        baseline_l2 = unwrap_rows(engine.execute_sql(q_l2).unwrap()).1;
        baseline_l2_sq = unwrap_rows(engine.execute_sql(q_l2_sq).unwrap()).1;
        baseline_cos_alias = unwrap_rows(engine.execute_sql(q_cos_alias_filter).unwrap()).1;
        baseline_bm25_where = unwrap_rows(engine.execute_sql(q_bm25_where).unwrap()).1;
        baseline_bm25_no_where = unwrap_rows(engine.execute_sql(q_bm25_no_where).unwrap()).1;
        baseline_bm25_nulls_last = unwrap_rows(engine.execute_sql(q_bm25_nulls_last).unwrap()).1;
        baseline_bm25_filtered = unwrap_rows(engine.execute_sql(q_bm25_filtered).unwrap()).1;

        // Sanity check: doc 1 ([10,0,0,0]) must win cosine, while doc 7 ([0.52,0.48,0,0]) wins L2!
        assert_eq!(baseline_cos[0][0], Value::Int(1));
        assert_eq!(baseline_l2[0][0], Value::Int(7));

        // 2. Create USING vamana and USING bm25 indexes.
        engine
            .execute_sql(
                "CREATE INDEX idx_art_emb ON articles (embedding) USING vamana;
                 CREATE INDEX idx_art_body ON articles (body) USING bm25;",
            )
            .unwrap();

        // 3. Verify EXPLAIN emits [VamanaIndexScan idx_art_emb] and [Bm25IndexScan idx_art_body].
        for sql in [q_cos, q_l2, q_l2_sq, q_cos_alias_filter] {
            let plan = unwrap_explain(engine.execute_sql(&format!("EXPLAIN {sql}")).unwrap());
            assert!(
                plan.contains("[VamanaIndexScan idx_art_emb]"),
                "expected [VamanaIndexScan idx_art_emb] for `{sql}`, got:\n{plan}"
            );
        }
        for sql in [
            q_bm25_where,
            q_bm25_no_where,
            q_bm25_nulls_last,
            q_bm25_filtered,
        ] {
            let plan = unwrap_explain(engine.execute_sql(&format!("EXPLAIN {sql}")).unwrap());
            assert!(
                plan.contains("[Bm25IndexScan idx_art_body]"),
                "expected [Bm25IndexScan idx_art_body] for `{sql}`, got:\n{plan}"
            );
        }

        // Opposite sort directions must NOT falsely push to Vamana.
        let bad_dir_plan = unwrap_explain(
            engine
                .execute_sql(
                    "EXPLAIN SELECT id FROM articles
                     ORDER BY vec_cosine(embedding, '[1.0, 0.0, 0.0, 0.0]') ASC LIMIT 3;",
                )
                .unwrap(),
        );
        assert!(
            !bad_dir_plan.contains("[VamanaIndexScan"),
            "cosine ASC should not push to Vamana:\n{bad_dir_plan}"
        );

        // 4. Verify 100% exact top-K parity against full-scan baselines!
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_cos).unwrap()).1,
            baseline_cos
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_l2).unwrap()).1,
            baseline_l2
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_l2_sq).unwrap()).1,
            baseline_l2_sq
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_cos_alias_filter).unwrap()).1,
            baseline_cos_alias
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_bm25_where).unwrap()).1,
            baseline_bm25_where
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_bm25_no_where).unwrap()).1,
            baseline_bm25_no_where
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_bm25_nulls_last).unwrap()).1,
            baseline_bm25_nulls_last
        );
        assert_eq!(baseline_bm25_nulls_last[0][0], Value::Int(2));
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_bm25_filtered).unwrap()).1,
            baseline_bm25_filtered
        );

        storage.checkpoint().unwrap();
    }

    // 5. Close & reopen: verify Vamana + BM25 indexes rebuild automatically from persisted rows,
    //    EXPLAIN still pushes down, and incremental INSERT/UPDATE/DELETE maintain exact parity!
    {
        let storage = dir.open_storage();
        let engine = QueryEngine::new(Arc::clone(&storage));

        let cos_plan = unwrap_explain(engine.execute_sql(&format!("EXPLAIN {q_cos}")).unwrap());
        assert!(cos_plan.contains("[VamanaIndexScan idx_art_emb]"));
        let bm25_plan = unwrap_explain(
            engine
                .execute_sql(&format!("EXPLAIN {q_bm25_where}"))
                .unwrap(),
        );
        assert!(bm25_plan.contains("[Bm25IndexScan idx_art_body]"));

        assert_eq!(
            unwrap_rows(engine.execute_sql(q_cos).unwrap()).1,
            baseline_cos
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_l2).unwrap()).1,
            baseline_l2
        );
        assert_eq!(
            unwrap_rows(engine.execute_sql(q_bm25_where).unwrap()).1,
            baseline_bm25_where
        );

        // Incremental INSERT of a new top match, UPDATE moving doc 1 away, DELETE removing doc 7.
        engine
            .execute_sql_with_params(
                "INSERT INTO articles VALUES ($1, $2, $3, $4);",
                &[
                    Value::Int(13),
                    Value::Text("systems".into()),
                    Value::Text(
                        "Rust storage engine storage engine rust database supermatch.".into(),
                    ),
                    encode_vector_value(&[0.50, 0.50, 0.0, 0.0]),
                ],
            )
            .unwrap();
        engine
            .execute_sql_with_params(
                "UPDATE articles SET body = $1, embedding = $2 WHERE id = 1;",
                &[
                    Value::Text("Unrelated gardening notes about soil and compost.".into()),
                    encode_vector_value(&[0.0, 0.0, 0.0, 5.0]),
                ],
            )
            .unwrap();
        engine
            .execute_sql("DELETE FROM articles WHERE id = 7;")
            .unwrap();

        // Rollback check: transient insert must not leak into Vamana or BM25 indexes.
        engine.execute_sql("BEGIN SI;").unwrap();
        engine
            .execute_sql_with_params(
                "INSERT INTO articles VALUES ($1, $2, $3, $4);",
                &[
                    Value::Int(99),
                    Value::Text("systems".into()),
                    Value::Text("rust storage engine btree ephemeral".into()),
                    encode_vector_value(&[1.0, 0.0, 0.0, 0.0]),
                ],
            )
            .unwrap();
        engine.execute_sql("ROLLBACK;").unwrap();

        let post_mut_cos = unwrap_rows(engine.execute_sql(q_cos).unwrap()).1;
        let post_mut_l2 = unwrap_rows(engine.execute_sql(q_l2).unwrap()).1;
        let post_mut_bm25 = unwrap_rows(engine.execute_sql(q_bm25_where).unwrap()).1;

        assert_eq!(post_mut_l2[0][0], Value::Int(13));
        assert_eq!(post_mut_bm25[0][0], Value::Int(13));
        assert!(!post_mut_cos
            .iter()
            .any(|r| r[0] == Value::Int(1) || r[0] == Value::Int(99)));
        assert!(!post_mut_l2.iter().any(|r| r[0] == Value::Int(7)));

        // Drop Vamana & BM25 indexes and confirm 100% parity with post-mutation full table scan!
        engine
            .execute_sql(
                "DROP INDEX idx_art_emb;
                 DROP INDEX idx_art_body;",
            )
            .unwrap();

        let full_cos = unwrap_rows(engine.execute_sql(q_cos).unwrap()).1;
        let full_l2 = unwrap_rows(engine.execute_sql(q_l2).unwrap()).1;
        let full_bm25 = unwrap_rows(engine.execute_sql(q_bm25_where).unwrap()).1;

        assert_eq!(post_mut_cos, full_cos);
        assert_eq!(post_mut_l2, full_l2);
        assert_eq!(post_mut_bm25, full_bm25);
    }
}

#[test]
fn wave1_decimal_exact_math_index_groupby_and_pax() {
    let dir = PersistentDir::new("wave1_decimal");
    let storage = dir.open_storage();
    let engine = QueryEngine::new(storage.clone());

    engine
        .execute_sql(
            "CREATE TABLE ledger (
                id INT PRIMARY KEY,
                acct TEXT NOT NULL,
                amount DECIMAL(10, 2) NOT NULL
            );
            CREATE INDEX idx_ledger_amount ON ledger (amount);",
        )
        .unwrap();

    // Exact decimal addition (no IEEE-754 0.30000000000000004 drift).
    let (_, sum_rows) = unwrap_rows(
        engine
            .execute_sql("SELECT CAST('0.1' AS DECIMAL(10, 2)) + CAST('0.2' AS DECIMAL(10, 2));")
            .unwrap(),
    );
    assert_eq!(sum_rows[0][0], Value::Decimal(30, 2));

    // Overflow beyond precision (10, 2) must fail cleanly.
    assert!(engine
        .execute_sql(
            "INSERT INTO ledger VALUES (99, 'bad', CAST('123456789.00' AS DECIMAL(10, 2)));"
        )
        .is_err());

    engine
        .execute_sql(
            "INSERT INTO ledger VALUES
                (1, 'ops', '-10.50'),
                (2, 'ops', '-0.25'),
                (3, 'dev', '0.00'),
                (4, 'dev', '1.0'),
                (5, 'dev', '1.00'),
                (6, 'ops', '10.25');",
        )
        .unwrap();

    // Secondary B+Tree ordering across negative, zero, equal-different-scale, and positive values.
    let (_, ordered) = unwrap_rows(
        engine
            .execute_sql("SELECT id, amount FROM ledger ORDER BY amount ASC, id ASC;")
            .unwrap(),
    );
    let ids: Vec<Value> = ordered.iter().map(|r| r[0].clone()).collect();
    assert_eq!(
        ids,
        vec![
            Value::Int(1),
            Value::Int(2),
            Value::Int(3),
            Value::Int(4),
            Value::Int(5),
            Value::Int(6),
        ]
    );

    // Exact SUM and AVG over DECIMAL.
    let (_, aggs) = unwrap_rows(
        engine
            .execute_sql("SELECT SUM(amount), AVG(amount) FROM ledger;")
            .unwrap(),
    );
    assert_eq!(aggs[0][0], Value::Decimal(150, 2)); // -10.50 - 0.25 + 0 + 1 + 1 + 10.25 = 1.50
    assert_eq!(aggs[0][1], Value::Decimal(250_000, 6)); // 1.50 / 6 = 0.25

    // GROUP BY canonicalization: 1.0 and 1.00 collapse into one group.
    let (_, grouped) = unwrap_rows(
        engine
            .execute_sql("SELECT amount, COUNT(*) FROM ledger WHERE id IN (4, 5) GROUP BY amount;")
            .unwrap(),
    );
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0][1], Value::Int(2));

    // Lossless PAX compaction round-trip for DECIMAL column.
    engine.compact_table("ledger").unwrap();
    let (_, pax_rows) = unwrap_rows(
        engine
            .execute_sql("SELECT id, amount FROM ledger WHERE amount < 0 ORDER BY amount ASC;")
            .unwrap(),
    );
    assert_eq!(pax_rows.len(), 2);
    assert_eq!(pax_rows[0][1], Value::Decimal(-1050, 2));
    assert_eq!(pax_rows[1][1], Value::Decimal(-25, 2));
}

#[test]
fn wave1_for_update_skip_locked_nowait_and_blocking_refresh() {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    let dir = PersistentDir::new("wave1_locks");
    let storage = dir.open_storage();
    let e1 = QueryEngine::new(storage.clone());

    e1.execute_sql(
        "CREATE TABLE jobs (
            id INT PRIMARY KEY,
            status TEXT NOT NULL
        );
        INSERT INTO jobs VALUES (1, 'pending'), (2, 'pending');",
    )
    .unwrap();
    let e2 = QueryEngine::new(storage.clone());

    // 1. Worker 1 locks row 1 exclusively.
    e1.execute_sql("BEGIN;").unwrap();
    let (_, claimed1) = unwrap_rows(
        e1.execute_sql("SELECT id FROM jobs WHERE status = 'pending' ORDER BY id ASC LIMIT 1 FOR UPDATE SKIP LOCKED;")
            .unwrap(),
    );
    assert_eq!(claimed1, vec![vec![Value::Int(1)]]);

    // 2. Worker 2 uses NOWAIT on row 1 -> immediate LockConflict.
    e2.execute_sql("BEGIN;").unwrap();
    let nowait_err = e2
        .execute_sql("SELECT id FROM jobs WHERE id = 1 FOR UPDATE NOWAIT;")
        .unwrap_err();
    assert!(matches!(nowait_err, ExecError::LockConflict(_)));

    // 3. Worker 2 uses SKIP LOCKED -> skips row 1 and claims row 2 immediately.
    let (_, claimed2) = unwrap_rows(
        e2.execute_sql("SELECT id FROM jobs WHERE status = 'pending' ORDER BY id ASC LIMIT 1 FOR UPDATE SKIP LOCKED;")
            .unwrap(),
    );
    assert_eq!(claimed2, vec![vec![Value::Int(2)]]);
    e2.execute_sql("ROLLBACK;").unwrap();

    // 4. Blocking FOR UPDATE waits until worker 1 commits update, then sees refreshed row.
    let (tx_ready, rx_ready) = mpsc::channel();
    let s_bg = storage.clone();
    let waiter = thread::spawn(move || {
        let ew = QueryEngine::new(s_bg);
        ew.execute_sql("BEGIN;").unwrap();
        tx_ready.send(()).unwrap();
        let (_, rows) = unwrap_rows(
            ew.execute_sql("SELECT id, status FROM jobs WHERE id = 1 FOR UPDATE;")
                .unwrap(),
        );
        ew.execute_sql("COMMIT;").unwrap();
        rows
    });
    rx_ready.recv().unwrap();
    thread::sleep(Duration::from_millis(60));
    e1.execute_sql("UPDATE jobs SET status = 'done' WHERE id = 1; COMMIT;")
        .unwrap();

    let refreshed = waiter.join().unwrap();
    assert_eq!(
        refreshed,
        vec![vec![Value::Int(1), Value::Text("done".into())]]
    );
}

#[test]
fn wave1_fk_on_update_and_deferrable_cyclic_persistence() {
    let dir = PersistentDir::new("wave1_fk");
    let storage = dir.open_storage();
    let engine = QueryEngine::new(storage.clone());

    // 1. 2-level ON UPDATE CASCADE + secondary index maintenance.
    engine
        .execute_sql(
            "CREATE TABLE orgs (id INT PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE teams (id INT PRIMARY KEY, org_id INT NOT NULL REFERENCES orgs(id) ON UPDATE CASCADE);
             CREATE TABLE members (id INT PRIMARY KEY, team_id INT NOT NULL REFERENCES teams(id) ON UPDATE CASCADE);
             CREATE INDEX idx_members_team ON members (team_id);
             INSERT INTO orgs VALUES (1, 'core');
             INSERT INTO teams VALUES (10, 1);
             INSERT INTO members VALUES (100, 10);",
        )
        .unwrap();
    engine
        .execute_sql("UPDATE orgs SET id = 2 WHERE id = 1;")
        .unwrap();
    let (_, trows) = unwrap_rows(
        engine
            .execute_sql("SELECT org_id FROM teams WHERE id = 10;")
            .unwrap(),
    );
    assert_eq!(trows, vec![vec![Value::Int(2)]]);
    engine
        .execute_sql("UPDATE teams SET id = 20 WHERE id = 10;")
        .unwrap();
    let (_, mrows) = unwrap_rows(
        engine
            .execute_sql("SELECT id FROM members WHERE team_id = 20;")
            .unwrap(),
    );
    assert_eq!(mrows, vec![vec![Value::Int(100)]]);

    // 2. ON UPDATE SET NULL (nullable succeeds, NOT NULL rejects) + RESTRICT rejects.
    engine
        .execute_sql(
            "CREATE TABLE p_null (id INT PRIMARY KEY);
             CREATE TABLE c_null (id INT PRIMARY KEY, pid INT REFERENCES p_null(id) ON UPDATE SET NULL);
             INSERT INTO p_null VALUES (1);
             INSERT INTO c_null VALUES (10, 1);
             UPDATE p_null SET id = 2 WHERE id = 1;",
        )
        .unwrap();
    let (_, cnull) = unwrap_rows(
        engine
            .execute_sql("SELECT pid FROM c_null WHERE id = 10;")
            .unwrap(),
    );
    assert_eq!(cnull, vec![vec![Value::Null]]);

    engine
        .execute_sql(
            "CREATE TABLE p_nn (id INT PRIMARY KEY);
             CREATE TABLE c_nn (id INT PRIMARY KEY, pid INT NOT NULL REFERENCES p_nn(id) ON UPDATE SET NULL);
             INSERT INTO p_nn VALUES (1);
             INSERT INTO c_nn VALUES (10, 1);",
        )
        .unwrap();
    assert!(engine
        .execute_sql("UPDATE p_nn SET id = 2 WHERE id = 1;")
        .is_err());

    engine
        .execute_sql(
            "CREATE TABLE p_res (id INT PRIMARY KEY);
             CREATE TABLE c_res (id INT PRIMARY KEY, pid INT NOT NULL REFERENCES p_res(id) ON UPDATE RESTRICT);
             INSERT INTO p_res VALUES (1);
             INSERT INTO c_res VALUES (10, 1);",
        )
        .unwrap();
    assert!(engine
        .execute_sql("UPDATE p_res SET id = 2 WHERE id = 1;")
        .is_err());

    // 3. Cyclic 2-table DEFERRABLE INITIALLY DEFERRED + SAVEPOINT + catalog reopen persistence.
    engine
        .execute_sql(
            "CREATE TABLE a (
                id INT PRIMARY KEY,
                b_id INT NOT NULL REFERENCES b(id) DEFERRABLE INITIALLY DEFERRED
             );
             CREATE TABLE b (
                id INT PRIMARY KEY,
                a_id INT NOT NULL REFERENCES a(id) ON UPDATE CASCADE DEFERRABLE INITIALLY DEFERRED
             );",
        )
        .unwrap();

    // Closed cycle commits cleanly.
    engine
        .execute_sql(
            "BEGIN;
             INSERT INTO b VALUES (100, 1);
             INSERT INTO a VALUES (1, 100);
             COMMIT;",
        )
        .unwrap();

    // Dangling deferred insert fails at COMMIT, and SAVEPOINT rolls it back cleanly.
    engine.execute_sql("BEGIN;").unwrap();
    engine.execute_sql("SAVEPOINT s1;").unwrap();
    engine
        .execute_sql("INSERT INTO b VALUES (200, 999);")
        .unwrap();
    assert!(engine.execute_sql("COMMIT;").is_err());
    engine.execute_sql("ROLLBACK TO SAVEPOINT s1;").unwrap();
    engine.execute_sql("COMMIT;").unwrap();

    // Reopen storage and verify deferred constraint metadata persisted in `_dinky_catalog`.
    drop(engine);
    storage.checkpoint().unwrap();
    drop(storage);
    let reopened = QueryEngine::new(dir.open_storage());
    reopened
        .execute_sql(
            "BEGIN;
             INSERT INTO b VALUES (300, 3);
             INSERT INTO a VALUES (3, 300);
             COMMIT;",
        )
        .unwrap();
}

#[test]
fn wave2_window_functions_and_frames() {
    let dir = PersistentDir::new("wave2-windows");
    let engine = QueryEngine::new(dir.open_storage());
    engine
        .execute_sql(
            "CREATE TABLE sales (id INT PRIMARY KEY, grp TEXT NOT NULL, score INT NOT NULL);
             INSERT INTO sales VALUES
               (1, 'a', 10),
               (2, 'a', 10),
               (3, 'a', 20),
               (4, 'a', 35),
               (5, 'b', 5),
               (6, 'b', 15);",
        )
        .unwrap();

    // LAG, LEAD (with offset & default), NTILE, PERCENT_RANK, CUME_DIST, FIRST/LAST/NTH_VALUE.
    let res = engine
        .execute_sql(
            "SELECT id,
                    LAG(score, 1, -1) OVER (PARTITION BY grp ORDER BY score, id),
                    LEAD(score, 2, -2) OVER (PARTITION BY grp ORDER BY score, id),
                    NTILE(2) OVER (PARTITION BY grp ORDER BY score, id),
                    PERCENT_RANK() OVER (PARTITION BY grp ORDER BY score),
                    CUME_DIST() OVER (PARTITION BY grp ORDER BY score),
                    FIRST_VALUE(id) OVER (PARTITION BY grp ORDER BY score, id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING),
                    LAST_VALUE(id) OVER (PARTITION BY grp ORDER BY score, id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING),
                    NTH_VALUE(score, 2) OVER (PARTITION BY grp ORDER BY score, id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING)
             FROM sales
             WHERE grp = 'a'
             ORDER BY id;",
        )
        .unwrap();
    let ExecResult::Rows { rows, .. } = res else {
        panic!("expected rows");
    };
    assert_eq!(rows.len(), 4);
    assert_eq!(
        rows[0],
        vec![
            Value::Int(1),
            Value::Int(-1),
            Value::Int(20),
            Value::Int(1),
            Value::Float(0.0),
            Value::Float(0.5),
            Value::Int(1),
            Value::Int(4),
            Value::Int(10),
        ]
    );
    assert_eq!(
        rows[1],
        vec![
            Value::Int(2),
            Value::Int(10),
            Value::Int(35),
            Value::Int(1),
            Value::Float(0.0),
            Value::Float(0.5),
            Value::Int(1),
            Value::Int(4),
            Value::Int(10),
        ]
    );
    assert_eq!(rows[2][1], Value::Int(10));
    assert_eq!(rows[2][2], Value::Int(-2));
    assert_eq!(rows[2][3], Value::Int(2));
    assert!((rows[2][4].as_f64_opt().unwrap() - (2.0 / 3.0)).abs() < 1e-9);
    assert!((rows[2][5].as_f64_opt().unwrap() - 0.75).abs() < 1e-9);
    assert_eq!(rows[3][4], Value::Float(1.0));
    assert_eq!(rows[3][5], Value::Float(1.0));

    // ROWS, RANGE, and GROUPS frames.
    let frames = engine
        .execute_sql(
            "SELECT id,
                    SUM(score) OVER (ORDER BY score, id ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING),
                    SUM(score) OVER (ORDER BY score RANGE BETWEEN 10 PRECEDING AND 10 FOLLOWING),
                    SUM(score) OVER (ORDER BY score GROUPS BETWEEN 1 PRECEDING AND CURRENT ROW)
             FROM sales
             WHERE grp = 'a'
             ORDER BY id;",
        )
        .unwrap();
    let ExecResult::Rows { rows, .. } = frames else {
        panic!("expected rows");
    };
    // id=1 (10): ROWS=[10,10]=20; RANGE [0,20]=[10,10,20]=40; GROUPS g0=[10,10]=20
    assert_eq!(
        rows[0],
        vec![
            Value::Int(1),
            Value::Int(20),
            Value::Int(40),
            Value::Int(20)
        ]
    );
    // id=2 (10): ROWS=[10,10,20]=40; RANGE [0,20]=40; GROUPS g0=20
    assert_eq!(
        rows[1],
        vec![
            Value::Int(2),
            Value::Int(40),
            Value::Int(40),
            Value::Int(20)
        ]
    );
    // id=3 (20): ROWS=[10,20,35]=65; RANGE [10,30]=[10,10,20]=40; GROUPS [g0,g1]=[10,10,20]=40
    assert_eq!(
        rows[2],
        vec![
            Value::Int(3),
            Value::Int(65),
            Value::Int(40),
            Value::Int(40)
        ]
    );
    // id=4 (35): ROWS=[20,35]=55; RANGE [25,45]=[35]=35; GROUPS [g1,g2]=[20,35]=55
    assert_eq!(
        rows[3],
        vec![
            Value::Int(4),
            Value::Int(55),
            Value::Int(35),
            Value::Int(55)
        ]
    );
}

trait ValueFloatExt {
    fn as_f64_opt(&self) -> Option<f64>;
}

impl ValueFloatExt for Value {
    fn as_f64_opt(&self) -> Option<f64> {
        match self {
            Value::Float(f) => Some(*f),
            _ => None,
        }
    }
}

#[test]
fn wave2_collations_builtin_custom_and_index() {
    let dir = PersistentDir::new("wave2-collations");
    let engine = QueryEngine::new(dir.open_storage());
    engine.register_collation("reverse", std::sync::Arc::new(|a, b| b.cmp(a)));

    engine
        .execute_sql(
            "CREATE TABLE names (
                id INT PRIMARY KEY,
                name TEXT NOT NULL COLLATE NOCASE,
                tag TEXT NOT NULL COLLATE RTRIM
             );
             CREATE INDEX idx_names_name ON names(name);
             INSERT INTO names VALUES
               (1, 'banana', 'x  '),
               (2, 'Apple', 'y'),
               (3, 'cherry', 'x');",
        )
        .unwrap();

    // EXPLAIN uses secondary index on NOCASE column, and lookup matches case-insensitively.
    let ExecResult::Explain(plan) = engine
        .execute_sql("EXPLAIN SELECT id FROM names WHERE name = 'apple';")
        .unwrap()
    else {
        panic!("expected explain");
    };
    assert!(
        plan.contains("[IndexScan idx_names_name]"),
        "expected IndexScan for NOCASE column, got:\n{plan}"
    );
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT id FROM names WHERE name = 'apple';")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Int(2)]]);

    // RTRIM matches trailing spaces.
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT id FROM names WHERE tag = 'x' ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Int(1)], vec![Value::Int(3)]]);

    // ORDER BY NOCASE vs BINARY vs custom reverse collation.
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT name FROM names ORDER BY name;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Text("Apple".into())],
            vec![Value::Text("banana".into())],
            vec![Value::Text("cherry".into())],
        ]
    );

    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT name FROM names ORDER BY name COLLATE reverse;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Text("cherry".into())],
            vec![Value::Text("banana".into())],
            vec![Value::Text("Apple".into())],
        ]
    );

    // Explicit BINARY overrides column default NOCASE and skips NOCASE index.
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT id FROM names WHERE name COLLATE BINARY = 'apple';")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert!(rows.is_empty());

    // UNICODE built-in folds case without locale-icu; under locale-icu it uses ICU4X UCA
    // default tertiary strength (case-sensitive, accent-aware).
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT id FROM names WHERE 'É' COLLATE UNICODE = 'é';")
        .unwrap()
    else {
        panic!("expected rows");
    };
    #[cfg(not(feature = "locale-icu"))]
    assert_eq!(rows.len(), 3);
    #[cfg(feature = "locale-icu")]
    assert_eq!(rows.len(), 0);

    #[cfg(not(feature = "locale-icu"))]
    {
        let err = engine
            .execute_sql("SELECT name FROM names ORDER BY name COLLATE \"sv-SE\";")
            .unwrap_err();
        assert!(matches!(err, ExecError::Unsupported(_)));
    }
}

#[cfg(feature = "locale-icu")]
#[test]
fn wave2_collation_locale_icu_sv_de() {
    let dir = PersistentDir::new("wave2-icu");
    let engine = QueryEngine::new(dir.open_storage());
    engine
        .execute_sql(
            "CREATE TABLE words (id INT PRIMARY KEY, w TEXT NOT NULL);
             INSERT INTO words VALUES (1, 'z'), (2, 'ö'), (3, 'a'), (4, 'ä');",
        )
        .unwrap();

    // Swedish: 'ö' sorts AFTER 'z'.
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT w FROM words WHERE w IN ('a', 'z', 'ö') ORDER BY w COLLATE \"sv-SE\";")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Text("a".into())],
            vec![Value::Text("z".into())],
            vec![Value::Text("ö".into())],
        ]
    );

    // German: 'ä' sorts before 'z' (near 'a').
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT w FROM words WHERE w IN ('a', 'ä', 'z') ORDER BY w COLLATE \"de-DE\";")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Text("a".into())],
            vec![Value::Text("ä".into())],
            vec![Value::Text("z".into())],
        ]
    );
}

#[test]
fn wave2_temp_tables_views_and_savepoints() {
    let dir = PersistentDir::new("wave2-temp");
    let storage = dir.open_storage();
    let engine = QueryEngine::new(storage.clone());

    engine
        .execute_sql(
            "CREATE TABLE items (id INT PRIMARY KEY, label TEXT NOT NULL);
             INSERT INTO items VALUES (1, 'main-row');
             CREATE TEMP TABLE items (id INT PRIMARY KEY, label TEXT NOT NULL);
             INSERT INTO items VALUES (1, 'temp-row');
             CREATE TEMP VIEW v_items AS SELECT id, label FROM items;",
        )
        .unwrap();

    // Unqualified shadows main; explicit main.items reads persistent table.
    let ExecResult::Rows { rows, .. } = engine.execute_sql("SELECT label FROM v_items;").unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Text("temp-row".into())]]);

    let ExecResult::Rows { rows, .. } =
        engine.execute_sql("SELECT label FROM main.items;").unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Text("main-row".into())]]);

    // SAVEPOINT + ROLLBACK TO SAVEPOINT reverts temp DML cleanly.
    engine
        .execute_sql(
            "BEGIN;
             SAVEPOINT sp1;
             INSERT INTO temp.items VALUES (2, 'ephemeral');
             ROLLBACK TO SAVEPOINT sp1;
             COMMIT;",
        )
        .unwrap();
    let ExecResult::Rows { rows, .. } = engine
        .execute_sql("SELECT COUNT(*) FROM temp.items;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Int(1)]]);

    // Temp objects vanish on reopen and are never persisted into `_dinky_catalog`.
    drop(engine);
    storage.checkpoint().unwrap();
    drop(storage);
    let reopened = QueryEngine::new(dir.open_storage());
    let ExecResult::Rows { rows, .. } = reopened.execute_sql("SELECT label FROM items;").unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Text("main-row".into())]]);
    assert!(reopened.execute_sql("SELECT * FROM v_items;").is_err());
}

#[test]
fn wave2_attach_detach_cross_db_join_dml_and_disable() {
    let main_dir = PersistentDir::new("wave2-attach-main");
    let aux_dir = PersistentDir::new("wave2-attach-aux");
    let aux_path = aux_dir.db_path();
    let aux_wal = aux_dir.dir.join("store.dinky.wal");
    let aux_path_str = aux_path.to_string_lossy().replace('\'', "''");

    // Seed aux DB via its own engine using `<path>.wal` convention matching ATTACH.
    {
        let aux_storage = open_storage_at(&aux_path, &aux_wal);
        let aux_engine = QueryEngine::new(aux_storage.clone());
        aux_engine
            .execute_sql(
                "CREATE TABLE extra (id INT PRIMARY KEY, note TEXT NOT NULL);
                 INSERT INTO extra VALUES (1, 'aux-one');",
            )
            .unwrap();
        drop(aux_engine);
        aux_storage.checkpoint().unwrap();
    }

    let main_engine = QueryEngine::new(main_dir.open_storage());
    main_engine
        .execute_sql(
            "CREATE TABLE src (id INT PRIMARY KEY, label TEXT NOT NULL);
             INSERT INTO src VALUES (1, 'alpha'), (2, 'beta');",
        )
        .unwrap();

    main_engine
        .execute_sql(&format!("ATTACH DATABASE '{aux_path_str}' AS db2;"))
        .unwrap();

    // Cross-DB JOIN.
    let ExecResult::Rows { rows, .. } = main_engine
        .execute_sql(
            "SELECT m.id, m.label, e.note
             FROM main.src m
             JOIN db2.extra e ON m.id = e.id;",
        )
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![vec![
            Value::Int(1),
            Value::Text("alpha".into()),
            Value::Text("aux-one".into()),
        ]]
    );

    // INSERT ... SELECT from main into attached, UPDATE, DELETE on attached.
    main_engine
        .execute_sql("INSERT INTO db2.extra SELECT id + 10, label FROM main.src;")
        .unwrap();
    main_engine
        .execute_sql("UPDATE db2.extra SET note = 'updated' WHERE id = 11;")
        .unwrap();
    main_engine
        .execute_sql("DELETE FROM db2.extra WHERE id = 1;")
        .unwrap();
    main_engine.execute_sql("DETACH DATABASE db2;").unwrap();

    // Reopen aux DB and confirm DML persisted durably.
    let aux_reopen = QueryEngine::new(open_storage_at(&aux_path, &aux_wal));
    let ExecResult::Rows { rows, .. } = aux_reopen
        .execute_sql("SELECT id, note FROM extra ORDER BY id;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(
        rows,
        vec![
            vec![Value::Int(11), Value::Text("updated".into())],
            vec![Value::Int(12), Value::Text("beta".into())],
        ]
    );

    // set_allow_attach(false) rejects ATTACH.
    main_engine.set_allow_attach(false);
    let err = main_engine
        .execute_sql(&format!("ATTACH DATABASE '{aux_path_str}' AS blocked;"))
        .unwrap_err();
    assert!(matches!(err, ExecError::Unsupported(_)));
}

#[test]
fn wave3_vacuum_reclaims_space_and_vacuum_into() {
    let dir = PersistentDir::new("wave3-vacuum");
    let storage = dir.open_storage();
    let engine = QueryEngine::new(storage.clone());

    engine
        .execute_sql(
            "CREATE TABLE blobs (id INT PRIMARY KEY, grp TEXT NOT NULL, payload BLOB NOT NULL);
             CREATE INDEX idx_blobs_grp ON blobs(grp);",
        )
        .unwrap();

    // Insert 2,000 rows (~1 KiB blob each) and checkpoint to bloat main file.
    engine.execute_sql("BEGIN;").unwrap();
    let blob_val = Value::Blob(vec![0xABu8; 1024]);
    for i in 0..2000i64 {
        let grp = Value::Text(format!("g{}", i % 10));
        engine
            .execute_sql_with_params(
                "INSERT INTO blobs VALUES ($1, $2, $3);",
                &[Value::Int(i), grp, blob_val.clone()],
            )
            .unwrap();
    }
    engine.execute_sql("COMMIT;").unwrap();
    storage.checkpoint().unwrap();

    // Delete 90% of rows and checkpoint so dead pages sit in the file.
    engine
        .execute_sql("DELETE FROM blobs WHERE id >= 200;")
        .unwrap();
    storage.checkpoint().unwrap();
    let before_bytes = std::fs::metadata(dir.db_path()).unwrap().len();

    // Reject VACUUM inside active transaction.
    engine.execute_sql("BEGIN;").unwrap();
    assert!(matches!(
        engine.execute_sql("VACUUM;"),
        Err(ExecError::TxState(_))
    ));
    engine.execute_sql("ROLLBACK;").unwrap();

    // VACUUM compacts and truncates unused tail pages.
    let res = engine.execute_sql("VACUUM;").unwrap();
    assert!(matches!(res, ExecResult::Ok(_)));
    let after_bytes = std::fs::metadata(dir.db_path()).unwrap().len();
    assert!(
        after_bytes < before_bytes,
        "expected VACUUM to shrink file: before={before_bytes}, after={after_bytes}"
    );

    // Reopen and verify exact row & secondary index parity.
    drop(engine);
    drop(storage);
    let reopened = QueryEngine::new(dir.open_storage());
    let ExecResult::Rows { rows, .. } = reopened
        .execute_sql("SELECT COUNT(*) FROM blobs WHERE grp = 'g3';")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Int(20)]]);

    // VACUUM INTO creates standalone DB, rejects existing path and disabled allow_attach.
    let out_path = dir.dir.join("snapshot.dinky");
    let out_str = out_path.to_string_lossy().replace('\'', "''");
    reopened
        .execute_sql(&format!("VACUUM INTO '{out_str}';"))
        .unwrap();
    assert!(out_path.exists());
    assert!(reopened
        .execute_sql(&format!("VACUUM INTO '{out_str}';"))
        .is_err());

    let out_wal = dir.dir.join("snapshot.dinky.wal");
    let snap_engine = QueryEngine::new(open_storage_at(&out_path, &out_wal));
    let ExecResult::Rows { rows, .. } = snap_engine
        .execute_sql("SELECT COUNT(*) FROM blobs;")
        .unwrap()
    else {
        panic!("expected rows");
    };
    assert_eq!(rows, vec![vec![Value::Int(200)]]);

    reopened.set_allow_attach(false);
    let blocked_path = dir.dir.join("blocked.dinky");
    let blocked_str = blocked_path.to_string_lossy().replace('\'', "''");
    assert!(matches!(
        reopened.execute_sql(&format!("VACUUM INTO '{blocked_str}';")),
        Err(ExecError::Unsupported(_))
    ));
}

#[test]
fn wave3_analyze_persists_dinky_stats_and_guides_selectivity() {
    let dir = PersistentDir::new("wave3-analyze");
    let storage = dir.open_storage();
    let engine = QueryEngine::new(storage.clone());

    engine
        .execute_sql(
            "CREATE TABLE events (id INT PRIMARY KEY, bucket INT, note TEXT);
             INSERT INTO events VALUES
               (1, 10, NULL),
               (2, 10, 'a'),
               (3, 20, 'b'),
               (4, 30, NULL),
               (5, 100, 'c');",
        )
        .unwrap();

    engine.execute_sql("ANALYZE events;").unwrap();
    let st = engine.table_stats("events").expect("stats populated");
    assert_eq!(st.row_count, 5);
    let note_st = st.col_stats.get("note").expect("note stats");
    assert_eq!(note_st.null_count, 2);
    assert_eq!(note_st.min_val, Some(Value::Text("a".into())));
    assert_eq!(note_st.max_val, Some(Value::Text("c".into())));
    let bucket_st = st.col_stats.get("bucket").expect("bucket stats");
    assert_eq!(bucket_st.null_count, 0);
    assert_eq!(bucket_st.min_val, Some(Value::Int(10)));
    assert_eq!(bucket_st.max_val, Some(Value::Int(100)));
    assert!(bucket_st.ndv >= 3.0);

    // Reopen and confirm `_dinky_stats` persisted cleanly.
    drop(engine);
    storage.checkpoint().unwrap();
    drop(storage);
    let reopened = QueryEngine::new(dir.open_storage());
    assert!(reopened
        .storage()
        .table_names()
        .iter()
        .any(|t| t == crate::STATS_TABLE));
    let st2 = reopened.table_stats("events").expect("persisted stats");
    assert_eq!(st2.row_count, 5);
    let note_st2 = st2.col_stats.get("note").expect("persisted note stats");
    assert_eq!(note_st2.null_count, 2);
    assert_eq!(note_st2.min_val, Some(Value::Text("a".into())));
    assert_eq!(note_st2.max_val, Some(Value::Text("c".into())));

    // Database-wide ANALYZE also succeeds cleanly.
    reopened.execute_sql("ANALYZE;").unwrap();
}

#[test]
fn wave3_spill_external_merge_sort_and_grace_hash_join_parity() {
    let dir = PersistentDir::new("wave3-spill");
    let engine = QueryEngine::new(dir.open_storage());
    engine
        .execute_sql(
            "CREATE TABLE lhs (id INT PRIMARY KEY, k INT, label TEXT COLLATE NOCASE, pad TEXT);
             CREATE TABLE rhs (id INT PRIMARY KEY, k INT, tag TEXT);",
        )
        .unwrap();

    engine.execute_sql("BEGIN;").unwrap();
    for i in 0..500i64 {
        let key_l = if i % 25 == 0 {
            Value::Null
        } else {
            Value::Int((i * 7) % 120)
        };
        let key_r = if i % 30 == 0 {
            Value::Null
        } else {
            Value::Int((i * 11) % 120)
        };
        let label = format!(
            "{}{:03}",
            if i % 2 == 0 { "A" } else { "a" },
            (500 - i) % 97
        );
        let pad = "p".repeat(200);
        engine
            .execute_sql_with_params(
                "INSERT INTO lhs VALUES ($1, $2, $3, $4);",
                &[Value::Int(i), key_l, Value::Text(label), Value::Text(pad)],
            )
            .unwrap();
        engine
            .execute_sql_with_params(
                "INSERT INTO rhs VALUES ($1, $2, $3);",
                &[Value::Int(i), key_r, Value::Text(format!("t{i}"))],
            )
            .unwrap();
    }
    engine.execute_sql("COMMIT;").unwrap();

    let queries = [
        "SELECT id, label FROM lhs ORDER BY label, id;",
        "SELECT l.id, r.id, r.tag FROM lhs l INNER JOIN rhs r ON l.k = r.k ORDER BY l.id, r.id;",
        "SELECT l.id, r.id FROM lhs l LEFT JOIN rhs r ON l.k = r.k ORDER BY l.id, r.id NULLS FIRST;",
        "SELECT l.id, r.id FROM lhs l FULL OUTER JOIN rhs r ON l.k = r.k ORDER BY l.id NULLS FIRST, r.id NULLS FIRST;",
    ];

    // 1. In-memory baseline (16 MiB budget -> 0 spills).
    engine.set_work_mem_bytes(16 * 1024 * 1024);
    let mut baseline = Vec::new();
    for sql in &queries {
        let ExecResult::Rows { rows, .. } = engine.execute_sql(sql).unwrap() else {
            panic!("expected rows");
        };
        baseline.push(rows);
    }
    assert_eq!(engine.spill_stats(), (0, 0));

    // 2. Forced spill mode (8 KiB budget -> external merge sort + Grace hash join).
    engine.set_work_mem_bytes(8 * 1024);
    for (idx, sql) in queries.iter().enumerate() {
        let ExecResult::Rows { rows, .. } = engine.execute_sql(sql).unwrap() else {
            panic!("expected rows");
        };
        assert_eq!(rows, baseline[idx], "spill mismatch on query #{idx}: {sql}");
    }
    let (sort_runs, hash_parts) = engine.spill_stats();
    assert!(
        sort_runs >= 2,
        "expected spilled sort runs >= 2, got {sort_runs}"
    );
    assert!(
        hash_parts >= 4,
        "expected spilled hash partitions >= 4, got {hash_parts}"
    );

    // 3. Verify zero leaked temp spill files for this process.
    let prefix = format!("dinkydb_spill_{}_", std::process::id());
    let leaked: Vec<_> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .collect();
    assert!(leaked.is_empty(), "leaked spill files: {leaked:?}");
}
