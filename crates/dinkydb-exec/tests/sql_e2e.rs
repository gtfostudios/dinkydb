//! Comprehensive end-to-end integration tests for `dinkydb-exec`:
//! OLTP fast-path point gets, incremental live views, PAX BRIN/Grafite/FSST+ pushdown,
//! RPT `BinaryFuse8` hash joins, CTEs, window functions, UPSERT/RETURNING, set ops, and SI/SSI.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dinkydb_core::{
    decode_row, encode_i64_key, DinkyConfig, IsolationMode, NamedProfile, StorageEngine, TxError,
    Value,
};
use dinkydb_exec::{BBox, ExecError, ExecResult, QueryEngine, RTreeIndex, MAX_TRIGGER_DEPTH};
use dinkydb_io::{PosixFileIo, PosixWalIo};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDb {
    dir: PathBuf,
    storage: Arc<StorageEngine>,
}

impl TempDb {
    fn open(name: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dinkydb_exec_test_{name}_{}_{}",
            std::process::id(),
            id
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
        let io = Arc::new(PosixFileIo::open(&dir.join("data.dinky"), cfg.page_size_bytes).unwrap());
        let wal_io = Arc::new(PosixWalIo::open(&dir.join("data.wal")).unwrap());
        let storage = StorageEngine::open(io, wal_io, cfg).unwrap();
        Self { dir, storage }
    }

    fn engine(&self) -> QueryEngine {
        QueryEngine::new(Arc::clone(&self.storage))
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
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

fn setup_dns_schema(engine: &QueryEngine) {
    engine
        .execute_sql(
            "CREATE TABLE domains (
                id INT PRIMARY KEY,
                domain TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL DEFAULT 'general',
                blocked BOOL NOT NULL DEFAULT false
            ) STRICT;",
        )
        .unwrap();

    engine
        .execute_sql(
            "CREATE TABLE clients (
                id INT PRIMARY KEY,
                hostname TEXT NOT NULL,
                subnet TEXT NOT NULL
            ) STRICT;",
        )
        .unwrap();

    engine
        .execute_sql(
            "CREATE TABLE dns_queries (
                id INT PRIMARY KEY,
                client_id INT NOT NULL,
                domain_id INT NOT NULL,
                domain_name TEXT NOT NULL,
                status TEXT NOT NULL,
                reply_ms INT NOT NULL CHECK (reply_ms >= 0)
            ) STRICT;",
        )
        .unwrap();

    engine
        .execute_sql("CREATE INDEX idx_dns_status ON dns_queries (status);")
        .unwrap();

    engine
        .execute_sql(
            "INSERT INTO domains (id, domain, category, blocked) VALUES
                (1, 'tracker.ads.example', 'advertising', true),
                (2, 'banner.ads.example', 'advertising', true),
                (3, 'api.service.example', 'core', false),
                (4, 'cdn.media.example', 'media', false);",
        )
        .unwrap();

    engine
        .execute_sql(
            "INSERT INTO clients (id, hostname, subnet) VALUES
                (10, 'workstation-1', '10.0.1.0/24'),
                (20, 'laptop-2', '10.0.1.0/24'),
                (30, 'tv-living', '10.0.2.0/24');",
        )
        .unwrap();

    engine
        .execute_sql(
            "INSERT INTO dns_queries (id, client_id, domain_id, domain_name, status, reply_ms) VALUES
                (1, 10, 1, 'tracker.ads.example', 'BLOCKED', 2),
                (2, 10, 3, 'api.service.example', 'ALLOWED', 24),
                (3, 20, 2, 'banner.ads.example', 'BLOCKED', 4),
                (4, 20, 3, 'api.service.example', 'ALLOWED', 36),
                (5, 30, 4, 'cdn.media.example', 'CACHED', 1);",
        )
        .unwrap();
}

#[test]
fn dns_live_view_updates_automatically_on_insert_update_delete() {
    let db = TempDb::open("live_view");
    let engine = db.engine();
    setup_dns_schema(&engine);

    // Register incremental live view over existing rows.
    engine
        .execute_sql(
            "CREATE LIVE VIEW dns_kpi_24h AS
             SELECT status, COUNT(*) AS total_q, AVG(reply_ms) AS avg_ms
             FROM dns_queries
             GROUP BY status;",
        )
        .unwrap();

    // 1. EXPLAIN must route to [LiveView].
    let plan_txt = unwrap_explain(
        engine
            .execute_sql("EXPLAIN SELECT * FROM dns_kpi_24h;")
            .unwrap(),
    );
    assert!(
        plan_txt.contains("[LiveView]"),
        "expected [LiveView] in EXPLAIN, got:\n{plan_txt}"
    );

    // 2. Initial materialized aggregates match base table.
    let (cols, rows) = unwrap_rows(
        engine
            .execute_sql("SELECT * FROM dns_kpi_24h ORDER BY status ASC;")
            .unwrap(),
    );
    assert_eq!(cols, vec!["status", "total_q", "avg_ms"]);
    assert_eq!(
        rows,
        vec![
            vec![
                Value::Text("ALLOWED".into()),
                Value::Int(2),
                Value::Float(30.0)
            ],
            vec![
                Value::Text("BLOCKED".into()),
                Value::Int(2),
                Value::Float(3.0)
            ],
            vec![
                Value::Text("CACHED".into()),
                Value::Int(1),
                Value::Float(1.0)
            ],
        ]
    );

    // 3. INSERT automatically updates live view in microseconds.
    engine
        .execute_sql(
            "INSERT INTO dns_queries VALUES
                (6, 10, 1, 'pixel.ads.example', 'BLOCKED', 9);",
        )
        .unwrap();
    let (_, rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT status, total_q, avg_ms FROM dns_kpi_24h WHERE status = 'BLOCKED';",
            )
            .unwrap(),
    );
    assert_eq!(
        rows,
        vec![vec![
            Value::Text("BLOCKED".into()),
            Value::Int(3),
            Value::Float(5.0)
        ]]
    );

    // 4. UPDATE changing both metric and group key updates old & new groups atomically.
    engine
        .execute_sql("UPDATE dns_queries SET status = 'ALLOWED', reply_ms = 60 WHERE id = 6;")
        .unwrap();
    let (_, rows) = unwrap_rows(
        engine
            .execute_sql("SELECT status, total_q, avg_ms FROM dns_kpi_24h ORDER BY status ASC;")
            .unwrap(),
    );
    assert_eq!(
        rows,
        vec![
            vec![
                Value::Text("ALLOWED".into()),
                Value::Int(3),
                Value::Float(40.0)
            ],
            vec![
                Value::Text("BLOCKED".into()),
                Value::Int(2),
                Value::Float(3.0)
            ],
            vec![
                Value::Text("CACHED".into()),
                Value::Int(1),
                Value::Float(1.0)
            ],
        ]
    );

    // 5. DELETE retracts row and prunes emptied group ('CACHED') cleanly.
    engine
        .execute_sql("DELETE FROM dns_queries WHERE id = 5;")
        .unwrap();
    let (_, rows) = unwrap_rows(
        engine
            .execute_sql("SELECT status, total_q FROM dns_kpi_24h ORDER BY status ASC;")
            .unwrap(),
    );
    assert_eq!(
        rows,
        vec![
            vec![Value::Text("ALLOWED".into()), Value::Int(3)],
            vec![Value::Text("BLOCKED".into()), Value::Int(2)],
        ]
    );
}

#[test]
fn explain_oltp_fastpath_rpt_join_and_cold_pax_scan() {
    let db = TempDb::open("explain_plans");
    let engine = db.engine();
    setup_dns_schema(&engine);

    // 1. OLTP PointGet Fast-Path on PK lookup.
    let pk_explain = unwrap_explain(
        engine
            .execute_sql("EXPLAIN SELECT domain, blocked FROM domains WHERE id = 1;")
            .unwrap(),
    );
    assert!(
        pk_explain.contains("[OLTP FastPath]"),
        "expected [OLTP FastPath], got:\n{pk_explain}"
    );
    let (cols, rows) = unwrap_rows(
        engine
            .execute_sql("SELECT domain, blocked FROM domains WHERE id = 1;")
            .unwrap(),
    );
    assert_eq!(cols, vec!["domain", "blocked"]);
    assert_eq!(
        rows,
        vec![vec![
            Value::Text("tracker.ads.example".into()),
            Value::Bool(true)
        ]]
    );

    // 2. HashJoin + RPT BinaryFuse8 on inner equi-join.
    let join_explain = unwrap_explain(
        engine
            .execute_sql(
                "EXPLAIN SELECT q.id, d.domain, c.hostname
                 FROM dns_queries q
                 INNER JOIN domains d ON q.domain_id = d.id
                 INNER JOIN clients c ON q.client_id = c.id;",
            )
            .unwrap(),
    );
    assert!(
        join_explain.contains("[HashJoin + RPT BinaryFuse8]"),
        "expected [HashJoin + RPT BinaryFuse8], got:\n{join_explain}"
    );
    let (_, join_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT q.id, d.domain, c.hostname
                 FROM dns_queries q
                 INNER JOIN domains d ON q.domain_id = d.id
                 INNER JOIN clients c ON q.client_id = c.id
                 ORDER BY q.id ASC;",
            )
            .unwrap(),
    );
    assert_eq!(join_rows.len(), 5);
    assert_eq!(
        join_rows[0],
        vec![
            Value::Int(1),
            Value::Text("tracker.ads.example".into()),
            Value::Text("workstation-1".into())
        ]
    );

    // 3. Compact hot table into cold PAX segment and verify [PaxScan (BRIN/Grafite/FSST+)] + LIKE pushdown!
    let compacted = engine.compact_table("dns_queries").unwrap();
    assert_eq!(compacted, 5);

    let pax_explain = unwrap_explain(
        engine
            .execute_sql(
                "EXPLAIN SELECT id, domain_name, reply_ms
                 FROM dns_queries
                 WHERE domain_name LIKE '%.ads.%' AND reply_ms BETWEEN 1 AND 10;",
            )
            .unwrap(),
    );
    assert!(
        pax_explain.contains("[PaxScan (BRIN/Grafite/FSST+)]"),
        "expected [PaxScan (BRIN/Grafite/FSST+)], got:\n{pax_explain}"
    );
    assert!(
        pax_explain.contains("brin_grafite=["),
        "expected pushed BRIN/Grafite range in EXPLAIN:\n{pax_explain}"
    );
    assert!(
        pax_explain.contains("fsst_like=["),
        "expected pushed FSST+ LIKE in EXPLAIN:\n{pax_explain}"
    );

    let (_, pax_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id, domain_name, reply_ms
                 FROM dns_queries
                 WHERE domain_name LIKE '%.ads.%' AND reply_ms BETWEEN 1 AND 10
                 ORDER BY id ASC;",
            )
            .unwrap(),
    );
    assert_eq!(
        pax_rows,
        vec![
            vec![
                Value::Int(1),
                Value::Text("tracker.ads.example".into()),
                Value::Int(2)
            ],
            vec![
                Value::Int(3),
                Value::Text("banner.ads.example".into()),
                Value::Int(4)
            ],
        ]
    );

    // 4. Even after compaction, PK lookup STILL uses OLTP FastPath!
    let pk_after_pax = unwrap_explain(
        engine
            .execute_sql("EXPLAIN SELECT * FROM dns_queries WHERE id = 4;")
            .unwrap(),
    );
    assert!(
        pk_after_pax.contains("[OLTP FastPath]"),
        "expected [OLTP FastPath] even after compaction:\n{pk_after_pax}"
    );
}

#[test]
fn upsert_returning_constraints_and_params() {
    let db = TempDb::open("upsert_returning");
    let engine = db.engine();
    setup_dns_schema(&engine);

    // 1. ON CONFLICT DO NOTHING skips duplicate cleanly.
    let res = engine
        .execute_sql(
            "INSERT INTO domains (id, domain, category, blocked)
             VALUES (1, 'tracker.ads.example', 'other', false)
             ON CONFLICT (id) DO NOTHING
             RETURNING id, domain;",
        )
        .unwrap();
    assert_eq!(
        res,
        ExecResult::Affected {
            count: 0,
            returning: Some((vec!["id".into(), "domain".into()], vec![]))
        }
    );

    // 2. ON CONFLICT DO UPDATE ... RETURNING with EXCLUDED references.
    let res = engine
        .execute_sql(
            "INSERT INTO domains (id, domain, category, blocked)
             VALUES (1, 'tracker.ads.example', 'telemetry', false)
             ON CONFLICT (id) DO UPDATE
             SET category = EXCLUDED.category, blocked = EXCLUDED.blocked
             RETURNING id, category, blocked;",
        )
        .unwrap();
    assert_eq!(
        res,
        ExecResult::Affected {
            count: 1,
            returning: Some((
                vec!["id".into(), "category".into(), "blocked".into()],
                vec![vec![
                    Value::Int(1),
                    Value::Text("telemetry".into()),
                    Value::Bool(false)
                ]]
            ))
        }
    );

    // 3. UPDATE ... RETURNING & DELETE ... RETURNING with positional params.
    let upd = engine
        .execute_sql_with_params(
            "UPDATE domains SET blocked = ? WHERE id = ? RETURNING id, blocked;",
            &[Value::Bool(true), Value::Int(1)],
        )
        .unwrap();
    assert_eq!(
        upd,
        ExecResult::Affected {
            count: 1,
            returning: Some((
                vec!["id".into(), "blocked".into()],
                vec![vec![Value::Int(1), Value::Bool(true)]]
            ))
        }
    );

    let del = engine
        .execute_sql_with_params(
            "DELETE FROM domains WHERE id = $1 RETURNING domain;",
            &[Value::Int(4)],
        )
        .unwrap();
    assert_eq!(
        del,
        ExecResult::Affected {
            count: 1,
            returning: Some((
                vec!["domain".into()],
                vec![vec![Value::Text("cdn.media.example".into())]]
            ))
        }
    );

    // 4. CHECK constraint and UNIQUE violation rejected.
    let check_err = engine
        .execute_sql("INSERT INTO dns_queries VALUES (99, 10, 1, 'bad.example', 'ALLOWED', -5);");
    assert!(matches!(check_err, Err(ExecError::Constraint(_))));

    let uq_err =
        engine.execute_sql("INSERT INTO domains (id, domain) VALUES (99, 'tracker.ads.example');");
    assert!(matches!(uq_err, Err(ExecError::Constraint(_))));
}

#[test]
fn joins_ctes_windows_group_having_set_ops_and_scalar_exprs() {
    let db = TempDb::open("advanced_sql");
    let engine = db.engine();
    setup_dns_schema(&engine);

    // Add a domain with zero queries to test LEFT JOIN NULL padding.
    engine
        .execute_sql(
            "INSERT INTO domains (id, domain, category, blocked)
             VALUES (5, 'unused.example', 'idle', false);",
        )
        .unwrap();

    // 1. LEFT JOIN + GROUP BY + HAVING + SUM(CASE WHEN ...) + ORDER BY + LIMIT + OFFSET.
    let (_, rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT d.domain,
                        COUNT(q.id) AS hits,
                        SUM(CASE WHEN q.status = 'BLOCKED' THEN 1 ELSE 0 END) AS blocked_hits
                 FROM domains d
                 LEFT JOIN dns_queries q ON d.id = q.domain_id
                 GROUP BY d.domain
                 HAVING COUNT(q.id) >= 0
                 ORDER BY hits DESC, d.domain ASC
                 LIMIT 3 OFFSET 1;",
            )
            .unwrap(),
    );
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0][0], Value::Text("banner.ads.example".into()));
    assert_eq!(rows[0][1], Value::Int(1));
    assert_eq!(rows[0][2], Value::Int(1));

    // 2. WITH CTE + Window Functions (ROW_NUMBER, RANK, DENSE_RANK, running SUM, partition AVG).
    let (_, win_rows) = unwrap_rows(
        engine
            .execute_sql(
                "WITH slow_or_all AS (
                    SELECT id, status, reply_ms FROM dns_queries WHERE reply_ms >= 1
                 )
                 SELECT id,
                        status,
                        reply_ms,
                        ROW_NUMBER() OVER (PARTITION BY status ORDER BY reply_ms DESC) AS rn,
                        SUM(reply_ms) OVER (PARTITION BY status ORDER BY reply_ms DESC) AS running_ms,
                        AVG(reply_ms) OVER (PARTITION BY status) AS status_avg
                 FROM slow_or_all
                 ORDER BY status ASC, rn ASC;",
            )
            .unwrap(),
    );
    assert_eq!(
        win_rows,
        vec![
            vec![
                Value::Int(4),
                Value::Text("ALLOWED".into()),
                Value::Int(36),
                Value::Int(1),
                Value::Int(36),
                Value::Float(30.0)
            ],
            vec![
                Value::Int(2),
                Value::Text("ALLOWED".into()),
                Value::Int(24),
                Value::Int(2),
                Value::Int(60),
                Value::Float(30.0)
            ],
            vec![
                Value::Int(3),
                Value::Text("BLOCKED".into()),
                Value::Int(4),
                Value::Int(1),
                Value::Int(4),
                Value::Float(3.0)
            ],
            vec![
                Value::Int(1),
                Value::Text("BLOCKED".into()),
                Value::Int(2),
                Value::Int(2),
                Value::Int(6),
                Value::Float(3.0)
            ],
            vec![
                Value::Int(5),
                Value::Text("CACHED".into()),
                Value::Int(1),
                Value::Int(1),
                Value::Int(1),
                Value::Float(1.0)
            ],
        ]
    );

    // 3. UNION / INTERSECT / EXCEPT + DISTINCT.
    let (_, union_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id FROM domains WHERE id <= 3
                 UNION
                 SELECT id FROM domains WHERE id >= 3
                 ORDER BY id ASC;",
            )
            .unwrap(),
    );
    assert_eq!(union_rows.len(), 5);

    let (_, inter_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id FROM domains WHERE id <= 3
                 INTERSECT
                 SELECT id FROM domains WHERE id >= 2
                 ORDER BY id ASC;",
            )
            .unwrap(),
    );
    assert_eq!(inter_rows, vec![vec![Value::Int(2)], vec![Value::Int(3)]]);

    let (_, except_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id FROM domains WHERE id <= 3
                 EXCEPT
                 SELECT id FROM domains WHERE id = 2
                 ORDER BY id ASC;",
            )
            .unwrap(),
    );
    assert_eq!(except_rows, vec![vec![Value::Int(1)], vec![Value::Int(3)]]);

    // 4. Scalar functions, CAST, concat, 3-valued NULL logic.
    let (_, scalar_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT COALESCE(NULL, LOWER('HELLO') || '-' || UPPER('world')) AS s,
                        LENGTH('dinkydb') AS n,
                        ABS(-42) AS a,
                        ROUND(12.3456, 2) AS r,
                        CAST('123' AS INT) + 7 AS c;",
            )
            .unwrap(),
    );
    assert_eq!(
        scalar_rows,
        vec![vec![
            Value::Text("hello-WORLD".into()),
            Value::Int(7),
            Value::Int(42),
            Value::Float(12.35),
            Value::Int(130)
        ]]
    );
}

#[test]
fn transactions_savepoints_and_ssi_serializability() {
    let db = TempDb::open("tx_ssi");
    let engine = db.engine();
    setup_dns_schema(&engine);

    engine
        .execute_sql(
            "CREATE LIVE VIEW status_cnt AS
             SELECT status, COUNT(*) AS cnt FROM dns_queries GROUP BY status;",
        )
        .unwrap();

    // 1. BEGIN SSI + SAVEPOINT + ROLLBACK TO SAVEPOINT + COMMIT.
    engine.execute_sql("BEGIN SSI;").unwrap();
    engine
        .execute_sql("INSERT INTO dns_queries VALUES (10, 10, 1, 'a.ads.example', 'BLOCKED', 5);")
        .unwrap();
    engine.execute_sql("SAVEPOINT sp1;").unwrap();
    engine
        .execute_sql("INSERT INTO dns_queries VALUES (11, 10, 1, 'b.ads.example', 'BLOCKED', 8);")
        .unwrap();
    // Inside tx, both 10 and 11 are visible.
    let (_, mid_rows) = unwrap_rows(
        engine
            .execute_sql("SELECT COUNT(*) FROM dns_queries WHERE id >= 10;")
            .unwrap(),
    );
    assert_eq!(mid_rows, vec![vec![Value::Int(2)]]);

    // Roll back sp1 -> row 11 disappears, row 10 remains.
    engine.execute_sql("ROLLBACK TO SAVEPOINT sp1;").unwrap();
    engine.execute_sql("RELEASE SAVEPOINT sp1;").unwrap();
    engine.execute_sql("COMMIT;").unwrap();

    // After COMMIT, row 10 is durable and live view saw ONLY +1 BLOCKED (not +2).
    let (_, after_rows) = unwrap_rows(
        engine
            .execute_sql("SELECT cnt FROM status_cnt WHERE status = 'BLOCKED';")
            .unwrap(),
    );
    assert_eq!(after_rows, vec![vec![Value::Int(3)]]);

    // 2. Concurrent SSI write-skew detection across two independent QueryEngine sessions!
    let s1 = db.engine();
    let s2 = db.engine();
    for s in [&s1, &s2] {
        s.execute_sql(
            "CREATE TABLE IF NOT EXISTS doctors (
                id INT PRIMARY KEY,
                on_call BOOL NOT NULL
            ) STRICT;",
        )
        .unwrap();
    }
    s1.execute_sql("INSERT INTO doctors VALUES (1, true), (2, true);")
        .unwrap();

    s1.execute_sql("BEGIN SSI;").unwrap();
    s2.execute_sql("BEGIN SSI;").unwrap();

    // Both read all doctors on call, then each updates a disjoint doctor off-call (classic write skew).
    let _ = s1
        .execute_sql("SELECT COUNT(*) FROM doctors WHERE on_call = true;")
        .unwrap();
    let _ = s2
        .execute_sql("SELECT COUNT(*) FROM doctors WHERE on_call = true;")
        .unwrap();

    s1.execute_sql("UPDATE doctors SET on_call = false WHERE id = 1;")
        .unwrap();
    s2.execute_sql("UPDATE doctors SET on_call = false WHERE id = 2;")
        .unwrap();

    s1.execute_sql("COMMIT;").unwrap();
    let s2_commit = s2.execute_sql("COMMIT;");
    assert!(
        matches!(s2_commit, Err(ExecError::Tx(TxError::SerializationFailure))),
        "expected SSI SerializationFailure on write skew, got {s2_commit:?}"
    );
}

#[test]
fn multi_batch_vectorized_scan_and_cold_pax_like_over_1500_rows() {
    let db = TempDb::open("multi_batch_pax");
    let engine = db.engine();
    engine
        .execute_sql(
            "CREATE TABLE dns_log (
                id INT PRIMARY KEY,
                domain TEXT NOT NULL,
                reply_ms INT NOT NULL
            ) STRICT;",
        )
        .unwrap();

    // Insert 1,500 rows (spans two 1024-row VectorBatches and two 1024-row PAX blocks).
    engine.execute_sql("BEGIN SI;").unwrap();
    let mut expected_hits = 0usize;
    for i in 1..=1500i64 {
        let domain = if i % 15 == 0 {
            format!("node{i}.ads.tracker.example")
        } else {
            format!("api{i}.service.example")
        };
        let reply_ms = i % 100;
        if i % 15 == 0 && (20..=60).contains(&reply_ms) {
            expected_hits += 1;
        }
        engine
            .execute_sql_with_params(
                "INSERT INTO dns_log VALUES (?, ?, ?);",
                &[Value::Int(i), Value::Text(domain), Value::Int(reply_ms)],
            )
            .unwrap();
    }
    engine.execute_sql("COMMIT;").unwrap();

    let compacted = engine.compact_table("dns_log").unwrap();
    assert_eq!(compacted, 1500);

    let plan = unwrap_explain(
        engine
            .execute_sql(
                "EXPLAIN SELECT id, domain FROM dns_log
                 WHERE domain LIKE '%.ads.%' AND reply_ms BETWEEN 20 AND 60;",
            )
            .unwrap(),
    );
    assert!(plan.contains("[PaxScan (BRIN/Grafite/FSST+)]"));

    let (_, rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id, domain FROM dns_log
                 WHERE domain LIKE '%.ads.%' AND reply_ms BETWEEN 20 AND 60;",
            )
            .unwrap(),
    );
    assert_eq!(rows.len(), expected_hits);
    assert!(expected_hits > 0);
}

#[test]
fn constant_folding_views_outer_joins_window_ties_and_subqueries() {
    let db = TempDb::open("edge_cases");
    let engine = db.engine();
    setup_dns_schema(&engine);

    // 1. Constant folding collapses `id = 1 + 0 AND (2 * 3 = 6)` into OLTP PointGet!
    let folded_plan = unwrap_explain(
        engine
            .execute_sql("EXPLAIN SELECT domain FROM domains WHERE id = 1 + 0 AND (2 * 3 = 6);")
            .unwrap(),
    );
    assert!(
        folded_plan.contains("[OLTP FastPath]"),
        "expected constant folding to unlock [OLTP FastPath], got:\n{folded_plan}"
    );
    let (_, rows) = unwrap_rows(
        engine
            .execute_sql("SELECT domain FROM domains WHERE id = 1 + 0 AND (2 * 3 = 6);")
            .unwrap(),
    );
    assert_eq!(rows, vec![vec![Value::Text("tracker.ads.example".into())]]);

    // 2. Standard VIEW + DROP VIEW.
    engine
        .execute_sql(
            "CREATE VIEW blocked_domains AS
             SELECT id, domain FROM domains WHERE blocked = true;",
        )
        .unwrap();
    let (_, vrows) = unwrap_rows(
        engine
            .execute_sql("SELECT domain FROM blocked_domains ORDER BY id ASC;")
            .unwrap(),
    );
    assert_eq!(
        vrows,
        vec![
            vec![Value::Text("tracker.ads.example".into())],
            vec![Value::Text("banner.ads.example".into())],
        ]
    );
    engine.execute_sql("DROP VIEW blocked_domains;").unwrap();

    // 3. Window function tie-breaking: ROW_NUMBER vs RANK vs DENSE_RANK.
    engine
        .execute_sql(
            "INSERT INTO dns_queries VALUES
                (6, 10, 1, 'dup.ads.example', 'BLOCKED', 4);",
        )
        .unwrap();
    let (_, ties) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id,
                        reply_ms,
                        ROW_NUMBER() OVER (ORDER BY reply_ms DESC) AS rn,
                        RANK() OVER (ORDER BY reply_ms DESC) AS rnk,
                        DENSE_RANK() OVER (ORDER BY reply_ms DESC) AS drnk
                 FROM dns_queries
                 WHERE status = 'BLOCKED'
                 ORDER BY reply_ms DESC, id ASC;",
            )
            .unwrap(),
    );
    // Two rows tied at reply_ms=4 (rank 1, dense_rank 1), then reply_ms=2 (rank 3, dense_rank 2).
    assert_eq!(ties.len(), 3);
    assert_eq!(ties[0][3], Value::Int(1));
    assert_eq!(ties[1][3], Value::Int(1));
    assert_eq!(ties[2][3], Value::Int(3));
    assert_eq!(ties[2][4], Value::Int(2));

    // 4. FULL OUTER JOIN + RIGHT JOIN + IN subquery + EXISTS + 3-valued NULL logic.
    engine
        .execute_sql("INSERT INTO domains VALUES (5, 'orphan.example', 'idle', false);")
        .unwrap();
    let (_, full_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT d.id, q.id
                 FROM domains d
                 FULL OUTER JOIN dns_queries q ON d.id = q.domain_id
                 WHERE q.id IS NULL;",
            )
            .unwrap(),
    );
    assert_eq!(full_rows, vec![vec![Value::Int(5), Value::Null]]);

    let (_, in_sq) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT domain FROM domains
                 WHERE id IN (SELECT domain_id FROM dns_queries WHERE status = 'CACHED')
                   AND EXISTS (SELECT 1 FROM clients WHERE id = 30);",
            )
            .unwrap(),
    );
    assert_eq!(in_sq, vec![vec![Value::Text("cdn.media.example".into())]]);

    let (_, logic) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT (NULL AND false) AS a,
                        (NULL OR true) AS b,
                        (NULL AND true) AS c,
                        (NOT NULL) AS d;",
            )
            .unwrap(),
    );
    assert_eq!(
        logic,
        vec![vec![
            Value::Bool(false),
            Value::Bool(true),
            Value::Null,
            Value::Null
        ]]
    );

    // 5. Cost-based join ordering puts smaller table on build side even when listed second.
    let join_plan = unwrap_explain(
        engine
            .execute_sql(
                "EXPLAIN SELECT q.id, c.hostname
                 FROM dns_queries q
                 INNER JOIN clients c ON q.client_id = c.id;",
            )
            .unwrap(),
    );
    assert!(
        join_plan.contains("build_est=3 probe_est=6"),
        "expected smaller table (clients=3) on build side, got:\n{join_plan}"
    );
}

#[test]
fn generated_columns_stored_and_virtual_lifecycle() {
    let db = TempDb::open("gen_cols");
    let engine = QueryEngine::new(db.storage.clone());

    engine
        .execute_sql(
            "CREATE TABLE line_items (
                id INT PRIMARY KEY,
                qty INT NOT NULL,
                price INT NOT NULL,
                subtotal INT GENERATED ALWAYS AS (qty * price) STORED,
                with_fee INT GENERATED ALWAYS AS (subtotal + 5) VIRTUAL
            ) STRICT;",
        )
        .unwrap();

    // 1. Positional INSERT omits generated columns and computes STORED + RETURNING VIRTUAL.
    let res = engine
        .execute_sql(
            "INSERT INTO line_items VALUES (1, 3, 10), (2, 4, 25) RETURNING id, subtotal, with_fee;",
        )
        .unwrap();
    let ExecResult::Affected {
        count: 2,
        returning: Some((_, ret_rows)),
    } = res
    else {
        panic!("expected Affected(2) with RETURNING");
    };
    assert_eq!(
        ret_rows,
        vec![
            vec![Value::Int(1), Value::Int(30), Value::Int(35)],
            vec![Value::Int(2), Value::Int(100), Value::Int(105)],
        ]
    );

    // 2. Verify raw storage persists STORED subtotal=30 and keeps VIRTUAL with_fee=NULL.
    let mut tx = db.storage.begin(IsolationMode::Si);
    let raw = tx
        .get("line_items", &encode_i64_key(1))
        .unwrap()
        .expect("row 1 present");
    tx.rollback();
    let stored_decoded = decode_row(&raw).unwrap();
    assert_eq!(stored_decoded[3], Value::Int(30));
    assert_eq!(stored_decoded[4], Value::Null);

    // 3. Explicit write to generated column (INSERT or UPDATE) must fail.
    assert!(matches!(
        engine
            .execute_sql("INSERT INTO line_items (id, qty, price, subtotal) VALUES (3, 1, 1, 99);"),
        Err(ExecError::Constraint(_))
    ));
    assert!(matches!(
        engine.execute_sql("UPDATE line_items SET subtotal = 999 WHERE id = 1;"),
        Err(ExecError::Constraint(_))
    ));
    assert!(matches!(
        engine.execute_sql("UPDATE line_items SET with_fee = 999 WHERE id = 1;"),
        Err(ExecError::Constraint(_))
    ));

    // 4. UPDATE recomputes STORED column and SELECT/WHERE evaluate VIRTUAL on the fly.
    engine
        .execute_sql("UPDATE line_items SET qty = 7 WHERE id = 1;")
        .unwrap();
    let (_, rows) = unwrap_rows(
        engine
            .execute_sql("SELECT with_fee FROM line_items WHERE with_fee >= 75 ORDER BY with_fee;")
            .unwrap(),
    );
    assert_eq!(rows, vec![vec![Value::Int(75)], vec![Value::Int(105)]]);

    let (_, stored_check) = unwrap_rows(
        engine
            .execute_sql("SELECT id, subtotal, with_fee FROM line_items WHERE id = 1;")
            .unwrap(),
    );
    assert_eq!(
        stored_check,
        vec![vec![Value::Int(1), Value::Int(70), Value::Int(75)]]
    );
}

#[test]
fn triggers_before_after_when_new_old_and_recursion_guard() {
    let db = TempDb::open("triggers");
    let engine = QueryEngine::new(db.storage.clone());

    engine
        .execute_sql(
            "CREATE TABLE accounts (id INT PRIMARY KEY, val INT NOT NULL) STRICT;
             CREATE TABLE audit (seq INT PRIMARY KEY, ev TEXT NOT NULL, acc_id INT, old_val INT, new_val INT) STRICT;
             CREATE TABLE seq_box (id INT PRIMARY KEY, n INT NOT NULL) STRICT;
             INSERT INTO seq_box VALUES (1, 0);

             CREATE TRIGGER trg_after_ins AFTER INSERT ON accounts
             BEGIN
                 UPDATE seq_box SET n = n + 1 WHERE id = 1;
                 INSERT INTO audit VALUES (NEW.id * 10 + 1, 'INS', NEW.id, NULL, NEW.val);
             END;

             CREATE TRIGGER trg_before_drop BEFORE UPDATE ON accounts
             FOR EACH ROW
             WHEN NEW.val < OLD.val
             BEGIN
                 INSERT INTO audit VALUES (NEW.id * 10 + 2, 'DROP', NEW.id, OLD.val, NEW.val);
             END;

             CREATE TRIGGER trg_after_del AFTER DELETE ON accounts
             BEGIN
                 INSERT INTO audit VALUES (OLD.id * 10 + 3, 'DEL', OLD.id, OLD.val, NULL);
             END;",
        )
        .unwrap();

    // AFTER INSERT fires.
    engine
        .execute_sql("INSERT INTO accounts VALUES (1, 100);")
        .unwrap();
    // BEFORE UPDATE WHEN NEW.val < OLD.val must NOT fire on increase.
    engine
        .execute_sql("UPDATE accounts SET val = 150 WHERE id = 1;")
        .unwrap();
    // BEFORE UPDATE WHEN NEW.val < OLD.val MUST fire on decrease.
    engine
        .execute_sql("UPDATE accounts SET val = 80 WHERE id = 1;")
        .unwrap();
    // AFTER DELETE fires.
    engine
        .execute_sql("DELETE FROM accounts WHERE id = 1;")
        .unwrap();

    let (_, audit_rows) = unwrap_rows(
        engine
            .execute_sql("SELECT seq, ev, acc_id, old_val, new_val FROM audit ORDER BY seq;")
            .unwrap(),
    );
    assert_eq!(
        audit_rows,
        vec![
            vec![
                Value::Int(11),
                Value::Text("INS".into()),
                Value::Int(1),
                Value::Null,
                Value::Int(100)
            ],
            vec![
                Value::Int(12),
                Value::Text("DROP".into()),
                Value::Int(1),
                Value::Int(150),
                Value::Int(80)
            ],
            vec![
                Value::Int(13),
                Value::Text("DEL".into()),
                Value::Int(1),
                Value::Int(80),
                Value::Null
            ],
        ]
    );

    // DROP TRIGGER stops firing.
    engine
        .execute_sql("DROP TRIGGER trg_after_ins; DROP TRIGGER IF EXISTS trg_missing;")
        .unwrap();
    engine
        .execute_sql("INSERT INTO accounts VALUES (2, 50);")
        .unwrap();
    let (_, count_rows) = unwrap_rows(engine.execute_sql("SELECT COUNT(*) FROM audit;").unwrap());
    assert_eq!(count_rows, vec![vec![Value::Int(3)]]);

    // Recursion guard stops infinite self-inserting trigger loop at MAX_TRIGGER_DEPTH.
    engine
        .execute_sql(
            "CREATE TABLE loop_tbl (id INT PRIMARY KEY) STRICT;
             CREATE TRIGGER trg_loop AFTER INSERT ON loop_tbl
             BEGIN
                 INSERT INTO loop_tbl VALUES (NEW.id + 1);
             END;",
        )
        .unwrap();
    let err = engine
        .execute_sql("INSERT INTO loop_tbl VALUES (1);")
        .unwrap_err();
    assert!(
        err.to_string().contains(&format!("{MAX_TRIGGER_DEPTH}")),
        "expected recursion depth error containing {MAX_TRIGGER_DEPTH}, got: {err}"
    );
}

#[test]
fn rtree_5000_boxes_matches_brute_force_and_sql_explain() {
    // Deterministic SplitMix64 generator (zero external dependencies).
    let mut rng_state = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next_u64 = || -> u64 {
        rng_state = rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = rng_state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    let mut next_f64 = |scale: f64| -> f64 { (next_u64() as f64 / u64::MAX as f64) * scale };

    // 1. Insert 5,000 2D boxes and validate overlap, containment, and k-NN against brute force.
    let mut rtree = RTreeIndex::new(2);
    let mut brute: Vec<(i64, BBox)> = Vec::with_capacity(5000);
    for id in 1..=5000_i64 {
        let x0 = next_f64(1000.0);
        let y0 = next_f64(1000.0);
        let w = next_f64(30.0);
        let h = next_f64(30.0);
        let b = BBox::new_2d(x0, x0 + w, y0, y0 + h).unwrap();
        rtree.insert(id, b.clone());
        brute.push((id, b));
    }
    assert_eq!(rtree.len(), 5000);

    for _ in 0..40 {
        let qx = next_f64(900.0);
        let qy = next_f64(900.0);
        let qw = next_f64(150.0);
        let qh = next_f64(150.0);
        let q = BBox::new_2d(qx, qx + qw, qy, qy + qh).unwrap();

        let got_ov = rtree.search_overlap(&q);
        let mut exp_ov: Vec<i64> = brute
            .iter()
            .filter(|(_, b)| b.overlaps(&q))
            .map(|(id, _)| *id)
            .collect();
        exp_ov.sort_unstable();
        assert_eq!(got_ov, exp_ov);

        let got_ct = rtree.search_contained(&q);
        let mut exp_ct: Vec<i64> = brute
            .iter()
            .filter(|(_, b)| q.contains(b))
            .map(|(id, _)| *id)
            .collect();
        exp_ct.sort_unstable();
        assert_eq!(got_ct, exp_ct);
    }

    for _ in 0..40 {
        let pt = [next_f64(1000.0), next_f64(1000.0)];
        let got_knn = rtree.nearest_k(&pt, 10);
        let mut exp_knn: Vec<(i64, f64)> = brute
            .iter()
            .map(|(id, b)| (*id, b.min_dist_sq(&pt)))
            .collect();
        exp_knn.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        exp_knn.truncate(10);
        let got_ids: Vec<i64> = got_knn.iter().map(|(id, _)| *id).collect();
        let exp_ids: Vec<i64> = exp_knn.iter().map(|(id, _)| *id).collect();
        assert_eq!(got_ids, exp_ids);
        for ((_, gd), (_, ed_sq)) in got_knn.iter().zip(exp_knn.iter()) {
            assert!((gd - ed_sq.sqrt()).abs() < 1e-9);
        }
    }

    // 2. Delete 500 boxes (exercises underflow condense + orphan reinsertion) and re-check.
    for id in (1..=5000_i64).step_by(10) {
        assert!(rtree.delete(id));
    }
    brute.retain(|(id, _)| id % 10 != 1);
    assert_eq!(rtree.len(), brute.len());
    let q_after = BBox::new_2d(200.0, 500.0, 200.0, 500.0).unwrap();
    let got_after = rtree.search_overlap(&q_after);
    let mut exp_after: Vec<i64> = brute
        .iter()
        .filter(|(_, b)| b.overlaps(&q_after))
        .map(|(id, _)| *id)
        .collect();
    exp_after.sort_unstable();
    assert_eq!(got_after, exp_after);

    // 3. Verify 3D R-Tree works cleanly.
    let mut r3 = RTreeIndex::new(3);
    r3.insert(1, BBox::new_3d(0.0, 10.0, 0.0, 10.0, 0.0, 10.0).unwrap());
    r3.insert(2, BBox::new_3d(20.0, 30.0, 20.0, 30.0, 20.0, 30.0).unwrap());
    assert_eq!(
        r3.search_overlap(&BBox::new_3d(5.0, 15.0, 5.0, 15.0, 5.0, 15.0).unwrap()),
        vec![1]
    );
    assert_eq!(r3.nearest_k(&[25.0, 25.0, 25.0], 1)[0].0, 2);

    // 4. Full SQL virtual table + EXPLAIN [RTreeOverlap] proof.
    let db = TempDb::open("rtree_sql");
    let engine = QueryEngine::new(db.storage.clone());
    engine
        .execute_sql(
            "CREATE VIRTUAL TABLE spatial_boxes USING rtree(id, min_x, max_x, min_y, max_y);
             INSERT INTO spatial_boxes VALUES (1, 0, 10, 0, 10), (2, 15, 25, 15, 25), (3, 50, 60, 50, 60);",
        )
        .unwrap();

    // Reject inverted bounds.
    assert!(engine
        .execute_sql("INSERT INTO spatial_boxes VALUES (9, 20, 10, 0, 5);")
        .is_err());

    let plan = unwrap_explain(
        engine
            .execute_sql(
                "EXPLAIN SELECT id FROM spatial_boxes
                 WHERE max_x >= 8 AND min_x <= 20 AND max_y >= 8 AND min_y <= 20;",
            )
            .unwrap(),
    );
    assert!(
        plan.contains("[RTreeOverlap]"),
        "expected [RTreeOverlap] in EXPLAIN plan, got:\n{plan}"
    );

    let (_, hits) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id FROM spatial_boxes
                 WHERE max_x >= 8 AND min_x <= 20 AND max_y >= 8 AND min_y <= 20
                 ORDER BY id;",
            )
            .unwrap(),
    );
    assert_eq!(hits, vec![vec![Value::Int(1)], vec![Value::Int(2)]]);

    // UPDATE & DELETE keep R-Tree synchronized.
    engine
        .execute_sql(
            "UPDATE spatial_boxes SET min_x = 12, max_x = 18, min_y = 12, max_y = 18 WHERE id = 3;",
        )
        .unwrap();
    engine
        .execute_sql("DELETE FROM spatial_boxes WHERE id = 1;")
        .unwrap();
    let (_, after_mut) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id FROM spatial_boxes
                 WHERE max_x >= 8 AND min_x <= 20 AND max_y >= 8 AND min_y <= 20
                 ORDER BY id;",
            )
            .unwrap(),
    );
    assert_eq!(after_mut, vec![vec![Value::Int(2)], vec![Value::Int(3)]]);
}

#[test]
fn sql_jsonb_operators_and_functions() {
    let db = TempDb::open("jsonb_ops");
    let engine = db.engine();

    engine
        .execute_sql(
            "CREATE TABLE accounts (
                id INT PRIMARY KEY,
                doc JSONB
            ) STRICT;",
        )
        .unwrap();

    engine
        .execute_sql(
            r#"INSERT INTO accounts (id, doc) VALUES
                (1, '{"user":{"name":"Ada","plan":"pro","age":36,"score":98.5,"active":true,"note":null},"tags":["rust","sql"],"items":[{"sku":"A1"},{"sku":"B2"}]}'),
                (2, '{"user":{"name":"Grace","plan":"free","age":29,"active":false},"tags":["db","ops"],"items":[{"sku":"C3"}]}'),
                (3, 'not-valid-json'),
                (4, NULL);"#,
        )
        .unwrap();

    // Also insert a UTF-8 JSONB stored as Value::Blob via parameter binding.
    engine
        .execute_sql_with_params(
            "INSERT INTO accounts (id, doc) VALUES ($1, $2);",
            &[
                Value::Int(5),
                Value::Blob(
                    br#"{"user":{"name":"Linus","plan":"pro"},"tags":["kernel","rust"]}"#.to_vec(),
                ),
            ],
        )
        .unwrap();

    // 1. Chained `->` and `->>`, dot-paths, array indices (int & text), and `json_extract`.
    let (_, rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT
                    doc -> 'user' ->> 'plan',
                    doc ->> 'user.age',
                    doc ->> 'user.score',
                    doc ->> 'user.active',
                    doc ->> 'user.note',
                    doc -> 'user' -> 'note',
                    doc -> 'tags' ->> 0,
                    doc -> 'tags' ->> '1',
                    json_extract(doc, '$.items[1].sku'),
                    json_extract(doc, '$.user.missing'),
                    json_valid(doc)
                 FROM accounts WHERE id = 1;",
            )
            .unwrap(),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0][0], Value::Text("pro".into()));
    assert_eq!(rows[0][1], Value::Int(36));
    assert_eq!(rows[0][2], Value::Float(98.5));
    assert_eq!(rows[0][3], Value::Bool(true));
    assert_eq!(rows[0][4], Value::Null);
    assert_eq!(rows[0][5], Value::Text("null".into()));
    assert_eq!(rows[0][6], Value::Text("rust".into()));
    assert_eq!(rows[0][7], Value::Text("sql".into()));
    assert_eq!(rows[0][8], Value::Text("B2".into()));
    assert_eq!(rows[0][9], Value::Null);
    assert_eq!(rows[0][10], Value::Bool(true));

    // 2. Invalid JSON and NULL propagation.
    let (_, bad_and_null) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id, doc -> 'user', doc ->> 'user.plan', json_valid(doc)
                 FROM accounts WHERE id IN (3, 4) ORDER BY id;",
            )
            .unwrap(),
    );
    assert_eq!(
        bad_and_null,
        vec![
            vec![Value::Int(3), Value::Null, Value::Null, Value::Bool(false)],
            vec![Value::Int(4), Value::Null, Value::Null, Value::Null],
        ]
    );

    // 3. `@>` deep JSONB containment (objects + arrays + Blob-backed JSONB).
    let (_, pro_rust) = unwrap_rows(
        engine
            .execute_sql(
                r#"SELECT id, doc -> 'user' ->> 'name'
                   FROM accounts
                   WHERE doc @> '{"user":{"plan":"pro"},"tags":["rust"]}'
                   ORDER BY id;"#,
            )
            .unwrap(),
    );
    assert_eq!(
        pro_rust,
        vec![
            vec![Value::Int(1), Value::Text("Ada".into())],
            vec![Value::Int(5), Value::Text("Linus".into())],
        ]
    );

    // 4. Filter by extracted scalar value with operator precedence.
    let (_, active_ids) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id FROM accounts WHERE doc -> 'user' ->> 'plan' = 'pro' AND id > 1;",
            )
            .unwrap(),
    );
    assert_eq!(active_ids, vec![vec![Value::Int(5)]]);
}

#[test]
fn sql_vector_similarity_blob_and_text() {
    let db = TempDb::open("vec_sql");
    let engine = db.engine();

    engine
        .execute_sql(
            "CREATE TABLE embeddings (
                id INT PRIMARY KEY,
                label TEXT NOT NULL,
                emb VECTOR(3)
            ) STRICT;",
        )
        .unwrap();

    let rows_in: &[(i64, &str, Option<&[f32]>)] = &[
        (1, "north", Some(&[1.0, 0.0, 0.0])),
        (2, "northeast", Some(&[0.7, 0.7, 0.0])),
        (3, "east", Some(&[0.0, 1.0, 0.0])),
        (4, "south", Some(&[-1.0, 0.0, 0.0])),
        (5, "missing", None),
    ];
    for &(id, label, vec_opt) in rows_in {
        let v = match vec_opt {
            Some(slice) => dinkydb_search::encode_vector_value(slice),
            None => Value::Null,
        };
        engine
            .execute_sql_with_params(
                "INSERT INTO embeddings (id, label, emb) VALUES ($1, $2, $3);",
                &[Value::Int(id), Value::Text(label.into()), v],
            )
            .unwrap();
    }

    // 1. Blob column compared against JSON float-array text literal with ORDER BY ... DESC LIMIT.
    let (_, top_cos) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id, label, vec_dims(emb), vec_cosine(emb, '[1.0, 0.0, 0.0]') AS sim
                 FROM embeddings
                 WHERE emb IS NOT NULL
                 ORDER BY vec_cosine(emb, '[1.0, 0.0, 0.0]') DESC
                 LIMIT 2;",
            )
            .unwrap(),
    );
    assert_eq!(top_cos.len(), 2);
    assert_eq!(top_cos[0][0], Value::Int(1));
    assert_eq!(top_cos[0][2], Value::Int(3));
    let Value::Float(s0) = top_cos[0][3] else {
        panic!("expected float");
    };
    assert!((s0 - 1.0).abs() < 1e-6);
    assert_eq!(top_cos[1][0], Value::Int(2));

    // 2. Blob column compared against Blob parameter: vec_l2, vec_l2_sq, vec_dot.
    let query_blob = dinkydb_search::encode_vector_value(&[0.0, 1.0, 0.0]);
    let (_, metrics) = unwrap_rows(
        engine
            .execute_sql_with_params(
                "SELECT id, vec_l2(emb, $1), vec_l2_sq(emb, $1), vec_dot(emb, $1)
                 FROM embeddings
                 WHERE id IN (1, 3)
                 ORDER BY vec_l2(emb, $1) ASC;",
                &[query_blob],
            )
            .unwrap(),
    );
    assert_eq!(metrics[0][0], Value::Int(3));
    assert_eq!(metrics[0][1], Value::Float(0.0));
    assert_eq!(metrics[0][2], Value::Float(0.0));
    assert_eq!(metrics[0][3], Value::Float(1.0));
    assert_eq!(metrics[1][0], Value::Int(1));
    let Value::Float(d1) = metrics[1][1] else {
        panic!("expected float");
    };
    assert!((d1 - 2.0_f64.sqrt()).abs() < 1e-5);
    assert_eq!(metrics[1][2], Value::Float(2.0));
    assert_eq!(metrics[1][3], Value::Float(0.0));

    // 3. Pure text JSON vectors + NULL propagation + dimension mismatch error.
    let (_, null_res) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT vec_cosine(emb, '[1.0, 0.0, 0.0]'), vec_dims(emb), vec_dot('[1, 2]', '[3, 4]')
                 FROM embeddings WHERE id = 5;",
            )
            .unwrap(),
    );
    assert_eq!(
        null_res,
        vec![vec![Value::Null, Value::Null, Value::Float(11.0)]]
    );

    let mismatch = engine.execute_sql("SELECT vec_cosine('[1.0, 0.0]', '[1.0, 0.0, 0.0]');");
    assert!(matches!(mismatch, Err(ExecError::TypeError(_))));
}

#[test]
fn sql_bm25_and_hybrid_multimodal_query() {
    let db = TempDb::open("hybrid_sql");
    let engine = db.engine();

    engine
        .execute_sql(
            "CREATE TABLE kb_docs (
                id INT PRIMARY KEY,
                title TEXT NOT NULL,
                body TEXT,
                meta JSONB NOT NULL,
                emb VECTOR(3) NOT NULL
            ) STRICT;",
        )
        .unwrap();

    struct DocRow<'a> {
        id: i64,
        title: &'a str,
        body: Option<&'a str>,
        meta: &'a str,
        vec: &'a [f32],
    }

    let docs = [
        DocRow {
            id: 1,
            title: "DNS Cache Tuning",
            body: Some("Authoritative DNS cache tuning reduces recursive cache latency."),
            meta: r#"{"published":true,"topic":"network","tags":["dns","perf"]}"#,
            vec: &[0.95, 0.30, 0.0],
        },
        DocRow {
            id: 2,
            title: "DNS Basics",
            body: Some("DNS DNS DNS primer covering records and zones."),
            meta: r#"{"published":true,"topic":"network","tags":["dns"]}"#,
            vec: &[0.85, 0.50, 0.0],
        },
        DocRow {
            id: 3,
            title: "Draft Cache Notes",
            body: Some("DNS cache internal draft with high relevance."),
            meta: r#"{"published":false,"topic":"network","tags":["dns"]}"#,
            vec: &[1.0, 0.0, 0.0],
        },
        DocRow {
            id: 4,
            title: "Storage Engine Internals",
            body: Some("B-tree pages, write-ahead logging, and MVCC snapshots."),
            meta: r#"{"published":true,"topic":"storage","tags":["db"]}"#,
            vec: &[0.0, 0.0, 1.0],
        },
        DocRow {
            id: 5,
            title: "Empty Body Entry",
            body: None,
            meta: r#"{"published":true,"topic":"misc"}"#,
            vec: &[0.5, 0.5, 0.0],
        },
    ];

    for d in &docs {
        engine
            .execute_sql_with_params(
                "INSERT INTO kb_docs (id, title, body, meta, emb) VALUES ($1, $2, $3, $4, $5);",
                &[
                    Value::Int(d.id),
                    Value::Text(d.title.into()),
                    d.body.map(|s| Value::Text(s.into())).unwrap_or(Value::Null),
                    Value::Text(d.meta.into()),
                    dinkydb_search::encode_vector_value(d.vec),
                ],
            )
            .unwrap();
    }

    // 1. Standalone BM25 ranking: unique term coverage ("dns" + "cache") beats repeated single term,
    //    unrelated doc scores 0.0, NULL body returns NULL.
    let (_, bm25_rows) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id, bm25_match(body, 'dns cache') AS score
                 FROM kb_docs
                 WHERE bm25_match(body, 'dns cache') > 0
                 ORDER BY bm25_match(body, 'dns cache') DESC;",
            )
            .unwrap(),
    );
    assert_eq!(bm25_rows.len(), 3);
    // Doc 3 (short, has both dns+cache) and Doc 1 (both dns+cache) outrank Doc 2 (only dns).
    assert_eq!(bm25_rows[2][0], Value::Int(2));
    let Value::Float(s_top) = bm25_rows[0][1] else {
        panic!("expected float");
    };
    let Value::Float(s_single) = bm25_rows[2][1] else {
        panic!("expected float");
    };
    assert!(s_top > s_single);

    let (_, zero_and_null) = unwrap_rows(
        engine
            .execute_sql(
                "SELECT id, bm25_match(body, 'dns cache')
                 FROM kb_docs WHERE id IN (4, 5) ORDER BY id;",
            )
            .unwrap(),
    );
    assert_eq!(
        zero_and_null,
        vec![
            vec![Value::Int(4), Value::Float(0.0)],
            vec![Value::Int(5), Value::Null],
        ]
    );

    // 2. Unified multimodal query: JSONB `@>` + `->>` filter + weighted `vec_cosine` + `bm25_match`.
    let (_, hybrid) = unwrap_rows(
        engine
            .execute_sql(
                r#"SELECT id,
                          title,
                          meta ->> 'topic' AS topic,
                          0.6 * vec_cosine(emb, '[1.0, 0.0, 0.0]') + 0.4 * bm25_match(body, 'dns cache') AS hybrid_score
                   FROM kb_docs
                   WHERE meta @> '{"published":true}' AND bm25_match(body, 'dns cache') > 0
                   ORDER BY 0.6 * vec_cosine(emb, '[1.0, 0.0, 0.0]') + 0.4 * bm25_match(body, 'dns cache') DESC
                   LIMIT 2;"#,
            )
            .unwrap(),
    );
    assert_eq!(hybrid.len(), 2);
    // Doc 3 is excluded by `published: true`, so Doc 1 wins over Doc 2.
    assert_eq!(hybrid[0][0], Value::Int(1));
    assert_eq!(hybrid[0][2], Value::Text("network".into()));
    assert_eq!(hybrid[1][0], Value::Int(2));
    let (Value::Float(h0), Value::Float(h1)) = (&hybrid[0][3], &hybrid[1][3]) else {
        panic!("expected float hybrid scores");
    };
    assert!(h0 > h1);
}
