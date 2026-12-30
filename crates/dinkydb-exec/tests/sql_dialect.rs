//! End-to-end SQL dialect parity tests for `dinkydb-sql` + `dinkydb-exec`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dinkydb_core::{DinkyConfig, NamedProfile, StorageEngine, Value};
use dinkydb_exec::{ExecError, ExecResult, QueryEngine};
use dinkydb_io::{PosixFileIo, PosixWalIo};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempDb {
    dir: PathBuf,
    storage: Option<Arc<StorageEngine>>,
    engine: Option<QueryEngine>,
}

impl TempDb {
    fn open_storage(dir: &Path) -> Arc<StorageEngine> {
        let cfg = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
        let io = Arc::new(PosixFileIo::open(&dir.join("data.dinky"), cfg.page_size_bytes).unwrap());
        let wal_io = Arc::new(PosixWalIo::open(&dir.join("data.wal")).unwrap());
        StorageEngine::open(io, wal_io, cfg).unwrap()
    }

    fn new(label: &str) -> Self {
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "dinkydb_sql_dialect_{}_{}_{}",
            std::process::id(),
            label,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let storage = Self::open_storage(&dir);
        let engine = QueryEngine::new(Arc::clone(&storage));
        Self {
            dir,
            storage: Some(storage),
            engine: Some(engine),
        }
    }

    fn engine(&self) -> &QueryEngine {
        self.engine.as_ref().unwrap()
    }

    fn exec(&self, sql: &str) -> ExecResult {
        self.engine().execute_sql(sql).unwrap()
    }

    fn rows(&self, sql: &str) -> Vec<Vec<Value>> {
        match self.exec(sql) {
            ExecResult::Rows { rows, .. } => rows,
            other => panic!("expected Rows for `{sql}`, got {other:?}"),
        }
    }

    fn reopen(&mut self) {
        if let Some(storage) = self.storage.as_ref() {
            storage.checkpoint().unwrap();
        }
        self.engine = None;
        self.storage = None;
        let storage = Self::open_storage(&self.dir);
        let engine = QueryEngine::new(Arc::clone(&storage));
        self.storage = Some(storage);
        self.engine = Some(engine);
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        self.engine = None;
        self.storage = None;
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn verbatim_ddl_types_backticks_enum_and_auto_increment() {
    let mut t = TempDb::new("ddl_autoinc");

    // Verbatim CREATE TABLE with extended column types, backticks, modifiers, and inline indexes.
    t.exec(
        "CREATE TABLE `articles` (
            `id` BIGINT(20) UNSIGNED NOT NULL AUTO_INCREMENT COMMENT 'primary id',
            `flags` TINYINT(1) UNSIGNED NOT NULL DEFAULT 0,
            `small_n` SMALLINT DEFAULT 1,
            `med_n` MEDIUMINT DEFAULT 2,
            `price` DECIMAL(10, 2) DEFAULT 9.95,
            `ratio` NUMERIC(8, 3) DEFAULT 1.5,
            `score` DOUBLE DEFAULT 0.0,
            `code` CHAR(2) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL,
            `title` VARCHAR(120) NOT NULL,
            `summary` TINYTEXT,
            `body` MEDIUMTEXT,
            `archive` LONGTEXT,
            `thumb` TINYBLOB,
            `asset` MEDIUMBLOB,
            `raw_bin` LONGBLOB,
            `token` VARBINARY(32),
            `status` ENUM('draft', 'published', 'archived') NOT NULL DEFAULT 'draft',
            `published_date` DATE,
            `updated_at` DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
            `meta` JSON,
            PRIMARY KEY (`id`),
            KEY `idx_status` (`status`),
            UNIQUE KEY `uq_code_title` (`code`, `title`)
        ) ENGINE=InnoDB AUTO_INCREMENT = 100 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='articles table';",
    );

    // 1. Omitted AUTO_INCREMENT starts at 100.
    t.exec("INSERT INTO `articles` (`code`, `title`, `status`) VALUES ('AU', 'First', 'draft');");
    assert_eq!(t.engine().last_insert_id(), 100);
    assert_eq!(
        t.rows("SELECT LAST_INSERT_ID();"),
        vec![vec![Value::Int(100)]]
    );

    // 2. NULL and 0 trigger AUTO_INCREMENT assignment.
    t.exec(
        "INSERT INTO `articles` (`id`, `code`, `title`, `status`) VALUES (NULL, 'AU', 'Second', 'published');",
    );
    assert_eq!(t.engine().last_insert_id(), 101);
    t.exec(
        "INSERT INTO `articles` (`id`, `code`, `title`, `status`) VALUES (0, 'US', 'Third', 'archived');",
    );
    assert_eq!(t.engine().last_insert_id(), 102);

    // 3. Explicit higher ID bumps sequence forward across reopen.
    t.exec("INSERT INTO `articles` (`id`, `code`, `title`) VALUES (150, 'UK', 'Jumped');");
    t.reopen();
    t.exec("INSERT INTO `articles` (`code`, `title`) VALUES ('NZ', 'AfterReopen');");
    assert_eq!(t.engine().last_insert_id(), 151);

    // 4. ENUM rejects invalid value.
    let bad = t.engine().execute_sql(
        "INSERT INTO `articles` (`code`, `title`, `status`) VALUES ('CA', 'Bad', 'deleted');",
    );
    assert!(matches!(bad, Err(ExecError::Constraint(_))));

    // 5. Inline UNIQUE KEY rejects duplicate `(code, title)`.
    let dup = t
        .engine()
        .execute_sql("INSERT INTO `articles` (`code`, `title`) VALUES ('AU', 'First');");
    assert!(matches!(dup, Err(ExecError::Constraint(_))));

    // 6. Verify persisted rows and default ENUM value.
    assert_eq!(
        t.rows("SELECT `id`, `status` FROM `articles` ORDER BY `id` ASC;"),
        vec![
            vec![Value::Int(100), Value::Text("draft".into())],
            vec![Value::Int(101), Value::Text("published".into())],
            vec![Value::Int(102), Value::Text("archived".into())],
            vec![Value::Int(150), Value::Text("draft".into())],
            vec![Value::Int(151), Value::Text("draft".into())],
        ]
    );

    // 7. Deleting the highest AUTO_INCREMENT row and reopening never reuses 151.
    t.exec("DELETE FROM `articles` WHERE `id` = 151;");
    t.reopen();
    t.exec("INSERT INTO `articles` (`code`, `title`) VALUES ('JP', 'NoReuse');");
    assert_eq!(t.engine().last_insert_id(), 152);

    // 8. 8 concurrent sessions inserting into the same AUTO_INCREMENT table commit cleanly
    //    with zero `_dinky_catalog` MVCC write-write conflicts.
    std::thread::scope(|s| {
        for worker in 0..8usize {
            let sess = t.engine().new_session();
            s.spawn(move || {
                for n in 0..25usize {
                    let code = format!("W{worker}");
                    let title = format!("concurrent-{worker}-{n}");
                    sess.execute_sql_with_params(
                        "INSERT INTO `articles` (`code`, `title`) VALUES (?, ?)",
                        &[Value::Text(code), Value::Text(title)],
                    )
                    .expect("concurrent AUTO_INCREMENT insert must not conflict on _dinky_catalog");
                }
            });
        }
    });
    assert_eq!(
        t.rows("SELECT COUNT(*) FROM `articles`;"),
        vec![vec![Value::Int(5 + 200)]]
    );
}

#[test]
fn alter_table_persists_across_reopen() {
    let mut t = TempDb::new("alter_table");

    t.exec("CREATE TABLE items (id INT PRIMARY KEY, name VARCHAR(64) NOT NULL);");
    t.exec("INSERT INTO items VALUES (1, 'alpha'), (2, 'beta');");

    t.exec("ALTER TABLE items ADD COLUMN qty INT DEFAULT 5;");
    t.exec("ALTER TABLE items ADD COLUMN tag ENUM('x', 'y') DEFAULT 'x';");
    t.exec("ALTER TABLE items RENAME COLUMN name TO title;");
    t.exec("ALTER TABLE items ADD UNIQUE INDEX uq_title (title);");
    t.exec("ALTER TABLE items ADD INDEX idx_qty (qty);");
    t.exec("ALTER TABLE items DROP INDEX idx_qty;");
    t.exec("ALTER TABLE items RENAME TO catalog_items;");

    t.reopen();

    // Verify renamed table, renamed column, added columns & defaults survived reopen.
    assert_eq!(
        t.rows("SELECT id, title, qty, tag FROM catalog_items ORDER BY id;"),
        vec![
            vec![
                Value::Int(1),
                Value::Text("alpha".into()),
                Value::Int(5),
                Value::Text("x".into()),
            ],
            vec![
                Value::Int(2),
                Value::Text("beta".into()),
                Value::Int(5),
                Value::Text("x".into()),
            ],
        ]
    );

    // Unique index added via ALTER TABLE still enforced after reopen.
    let dup = t
        .engine()
        .execute_sql("INSERT INTO catalog_items (id, title) VALUES (3, 'alpha');");
    assert!(matches!(dup, Err(ExecError::Constraint(_))));

    // Drop column and reopen again.
    t.exec("ALTER TABLE catalog_items DROP COLUMN tag;");
    t.reopen();
    assert_eq!(
        t.rows("SELECT * FROM catalog_items ORDER BY id;"),
        vec![
            vec![Value::Int(1), Value::Text("alpha".into()), Value::Int(5)],
            vec![Value::Int(2), Value::Text("beta".into()), Value::Int(5)],
        ]
    );
}

#[test]
fn foreign_keys_cascade_set_null_and_restrict() {
    let t = TempDb::new("fk_actions");

    t.exec("CREATE TABLE orgs (id INT PRIMARY KEY, name TEXT NOT NULL);");
    t.exec(
        "CREATE TABLE teams (
            id INT PRIMARY KEY,
            org_id INT NOT NULL,
            name TEXT NOT NULL,
            FOREIGN KEY (org_id) REFERENCES orgs(id) ON DELETE CASCADE
        );",
    );
    t.exec(
        "CREATE TABLE members (
            id INT PRIMARY KEY,
            team_id INT,
            name TEXT NOT NULL,
            FOREIGN KEY (team_id) REFERENCES teams(id) ON DELETE SET NULL
        );",
    );
    t.exec(
        "CREATE TABLE audit_logs (
            id INT PRIMARY KEY,
            org_id INT NOT NULL REFERENCES orgs(id) ON DELETE RESTRICT
        );",
    );

    t.exec("INSERT INTO orgs VALUES (1, 'Acme'), (2, 'Beta');");
    t.exec("INSERT INTO teams VALUES (10, 1, 'Core'), (20, 2, 'Ops');");
    t.exec("INSERT INTO members VALUES (100, 10, 'Alice'), (200, 20, 'Bob');");
    t.exec("INSERT INTO audit_logs VALUES (1, 2);");

    // INSERT with nonexistent parent rejected.
    let bad_ins = t
        .engine()
        .execute_sql("INSERT INTO teams VALUES (99, 999, 'Ghost');");
    assert!(matches!(bad_ins, Err(ExecError::Constraint(_))));

    // UPDATE child FK to nonexistent parent rejected.
    let bad_upd = t
        .engine()
        .execute_sql("UPDATE teams SET org_id = 999 WHERE id = 10;");
    assert!(matches!(bad_upd, Err(ExecError::Constraint(_))));

    // DELETE parent blocked by RESTRICT in audit_logs (atomic rollback!).
    let blocked = t.engine().execute_sql("DELETE FROM orgs WHERE id = 2;");
    assert!(matches!(blocked, Err(ExecError::Constraint(_))));
    assert_eq!(t.rows("SELECT id FROM teams WHERE id = 20;").len(), 1);
    assert_eq!(
        t.rows("SELECT team_id FROM members WHERE id = 200;"),
        vec![vec![Value::Int(20)]]
    );

    // DELETE org 1 cascades to team 10, which sets members.team_id = NULL for Alice.
    t.exec("DELETE FROM orgs WHERE id = 1;");
    assert!(t.rows("SELECT id FROM teams WHERE id = 10;").is_empty());
    assert_eq!(
        t.rows("SELECT id, team_id FROM members WHERE id = 100;"),
        vec![vec![Value::Int(100), Value::Null]]
    );
}

#[test]
fn insert_ignore_and_on_duplicate_key_update_values() {
    let t = TempDb::new("dml_upsert_ignore");

    t.exec("CREATE TABLE parents (id INT PRIMARY KEY);");
    t.exec("INSERT INTO parents VALUES (1), (2);");
    t.exec(
        "CREATE TABLE counters (
            id INT PRIMARY KEY,
            parent_id INT REFERENCES parents(id),
            label ENUM('a', 'b') NOT NULL,
            hits INT NOT NULL DEFAULT 0,
            UNIQUE (label, parent_id)
        );",
    );

    // INSERT IGNORE skips PK dup, ENUM violation, and FK violation without aborting batch.
    t.exec(
        "INSERT IGNORE INTO counters (id, parent_id, label, hits) VALUES
            (1, 1, 'a', 10),
            (1, 1, 'a', 99),
            (2, 1, 'z', 5),
            (3, 999, 'b', 5),
            (4, 2, 'b', 20);",
    );
    assert_eq!(
        t.rows("SELECT id, hits FROM counters ORDER BY id;"),
        vec![
            vec![Value::Int(1), Value::Int(10)],
            vec![Value::Int(4), Value::Int(20)],
        ]
    );

    // ON DUPLICATE KEY UPDATE with VALUES(col) referencing proposed insert value.
    t.exec(
        "INSERT INTO counters (id, parent_id, label, hits) VALUES
            (1, 1, 'a', 7),
            (5, 2, 'a', 3)
        ON DUPLICATE KEY UPDATE hits = hits + VALUES(hits);",
    );
    assert_eq!(
        t.rows("SELECT id, hits FROM counters ORDER BY id;"),
        vec![
            vec![Value::Int(1), Value::Int(17)],
            vec![Value::Int(4), Value::Int(20)],
            vec![Value::Int(5), Value::Int(3)],
        ]
    );
}

#[test]
fn delete_order_by_limit_and_update_join() {
    let t = TempDb::new("delete_limit_update_join");

    t.exec("CREATE TABLE jobs (id INT PRIMARY KEY, prio INT NOT NULL, status TEXT NOT NULL);");
    t.exec("CREATE TABLE boosts (job_id INT PRIMARY KEY, bonus INT NOT NULL);");
    t.exec(
        "INSERT INTO jobs VALUES
            (1, 10, 'open'),
            (2, 5, 'open'),
            (3, 30, 'open'),
            (4, 20, 'open');",
    );
    t.exec("INSERT INTO boosts VALUES (1, 100), (3, 50);");

    // UPDATE INNER JOIN
    t.exec(
        "UPDATE jobs j INNER JOIN boosts b ON j.id = b.job_id
         SET j.prio = j.prio + b.bonus, j.status = 'boosted';",
    );
    assert_eq!(
        t.rows("SELECT id, prio, status FROM jobs ORDER BY id;"),
        vec![
            vec![
                Value::Int(1),
                Value::Int(110),
                Value::Text("boosted".into())
            ],
            vec![Value::Int(2), Value::Int(5), Value::Text("open".into())],
            vec![Value::Int(3), Value::Int(80), Value::Text("boosted".into())],
            vec![Value::Int(4), Value::Int(20), Value::Text("open".into())],
        ]
    );

    // UPDATE LEFT JOIN preserves unmatched rows.
    t.exec(
        "UPDATE jobs j LEFT JOIN boosts b ON j.id = b.job_id
         SET j.status = IF(b.job_id IS NULL, 'unboosted', j.status);",
    );
    assert_eq!(
        t.rows("SELECT id, status FROM jobs ORDER BY id;"),
        vec![
            vec![Value::Int(1), Value::Text("boosted".into())],
            vec![Value::Int(2), Value::Text("unboosted".into())],
            vec![Value::Int(3), Value::Text("boosted".into())],
            vec![Value::Int(4), Value::Text("unboosted".into())],
        ]
    );

    // DELETE ... ORDER BY ... LIMIT n removes lowest 2 priority jobs.
    t.exec("DELETE FROM jobs ORDER BY prio ASC LIMIT 2;");
    assert_eq!(
        t.rows("SELECT id FROM jobs ORDER BY id;"),
        vec![vec![Value::Int(1)], vec![Value::Int(3)]]
    );
}

#[test]
fn union_correlated_subqueries_distinct_having_and_two_arg_limit() {
    let t = TempDb::new("queries_subqueries");

    t.exec("CREATE TABLE users (id INT PRIMARY KEY, name TEXT NOT NULL, dept TEXT NOT NULL);");
    t.exec("CREATE TABLE orders (id INT PRIMARY KEY, user_id INT NOT NULL, amount INT NOT NULL);");
    t.exec(
        "INSERT INTO users VALUES (1, 'Alice', 'eng'), (2, 'Bob', 'eng'), (3, 'Carol', 'sales');",
    );
    t.exec("INSERT INTO orders VALUES (10, 1, 50), (11, 1, 80), (12, 3, 25);");

    // UNION deduplicates, UNION ALL preserves all; outer ORDER BY + two-argument LIMIT offset, count.
    assert_eq!(
        t.rows(
            "SELECT dept FROM users WHERE id <= 2
             UNION
             SELECT dept FROM users WHERE id >= 2
             ORDER BY dept ASC;",
        ),
        vec![
            vec![Value::Text("eng".into())],
            vec![Value::Text("sales".into())],
        ]
    );
    assert_eq!(
        t.rows(
            "SELECT dept FROM users WHERE id <= 2
             UNION ALL
             SELECT dept FROM users WHERE id >= 2
             ORDER BY dept ASC
             LIMIT 1, 2;",
        ),
        vec![
            vec![Value::Text("eng".into())],
            vec![Value::Text("eng".into())],
        ]
    );

    // Correlated EXISTS / NOT EXISTS
    assert_eq!(
        t.rows(
            "SELECT u.name FROM users u
             WHERE EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id AND o.amount >= 50)
             ORDER BY u.id;",
        ),
        vec![vec![Value::Text("Alice".into())]]
    );
    assert_eq!(
        t.rows(
            "SELECT u.name FROM users u
             WHERE NOT EXISTS (SELECT 1 FROM orders o WHERE o.user_id = u.id)
             ORDER BY u.id;",
        ),
        vec![vec![Value::Text("Bob".into())]]
    );

    // IN / NOT IN subquery (correlated & uncorrelated)
    assert_eq!(
        t.rows("SELECT name FROM users WHERE id IN (SELECT user_id FROM orders) ORDER BY id;"),
        vec![
            vec![Value::Text("Alice".into())],
            vec![Value::Text("Carol".into())],
        ]
    );
    assert_eq!(
        t.rows(
            "SELECT name FROM users u
             WHERE u.id NOT IN (SELECT o.user_id FROM orders o WHERE o.user_id = u.id)
             ORDER BY u.id;",
        ),
        vec![vec![Value::Text("Bob".into())]]
    );

    // SELECT DISTINCT, HAVING, GROUP_CONCAT
    assert_eq!(
        t.rows("SELECT DISTINCT dept FROM users ORDER BY dept;"),
        vec![
            vec![Value::Text("eng".into())],
            vec![Value::Text("sales".into())],
        ]
    );
    assert_eq!(
        t.rows(
            "SELECT dept, GROUP_CONCAT(name SEPARATOR ' | ') AS names
             FROM users
             GROUP BY dept
             HAVING COUNT(*) >= 2;",
        ),
        vec![vec![
            Value::Text("eng".into()),
            Value::Text("Alice | Bob".into()),
        ]]
    );
}

#[test]
fn scalar_date_interval_json_window_and_multimodal_aliases() {
    let t = TempDb::new("functions_and_aliases");

    // Date & interval arithmetic
    let now_row = t.rows("SELECT NOW(), UTC_TIMESTAMP(), CURRENT_TIMESTAMP, UNIX_TIMESTAMP();");
    assert!(matches!(now_row[0][0], Value::Timestamp(ts) if ts > 1_700_000_000));
    assert!(matches!(now_row[0][1], Value::Timestamp(ts) if ts > 1_700_000_000));
    assert!(matches!(now_row[0][2], Value::Timestamp(ts) if ts > 1_700_000_000));
    assert!(matches!(now_row[0][3], Value::Int(ts) if ts > 1_700_000_000));

    assert_eq!(
        t.rows(
            "SELECT
                UNIX_TIMESTAMP('2026-01-01 00:00:00'),
                FROM_UNIXTIME(1767225600),
                DATE_ADD('2026-01-01 00:00:00', INTERVAL 2 DAY),
                DATE_SUB('2026-01-10', INTERVAL 1 WEEK),
                '2026-01-01 12:00:00' + INTERVAL 3 HOUR,
                '2026-01-01 12:30:00' - INTERVAL 30 MINUTE,
                '2026-01-01 00:00:00' + INTERVAL 45 SECOND;",
        ),
        vec![vec![
            Value::Int(1_767_225_600),
            Value::Text("2026-01-01 00:00:00".into()),
            Value::Text("2026-01-03 00:00:00".into()),
            Value::Text("2026-01-03".into()),
            Value::Text("2026-01-01 15:00:00".into()),
            Value::Text("2026-01-01 12:00:00".into()),
            Value::Text("2026-01-01 00:00:45".into()),
        ]]
    );

    // String, conditional & JSON functions
    assert_eq!(
        t.rows(
            "SELECT
                IFNULL(NULL, 'fallback'),
                IF(1 = 1, 'yes', 'no'),
                IF(1 = 0, 10 / 0, 42),
                LOWER('ABC'),
                UPPER('xyz'),
                LENGTH('hello'),
                TRIM('  hi  '),
                SUBSTRING('abcdef', 2, 3),
                SUBSTR('abcdef', 4),
                CONCAT('a', '-', 'b'),
                CONCAT('a', NULL, 'b'),
                REPLACE('foo bar foo', 'foo', 'baz'),
                JSON_UNQUOTE('\"hello\"'),
                JSON_CONTAINS('{\"a\":1,\"tags\":[\"rust\",\"sql\"]}', '{\"tags\":[\"rust\"]}');",
        ),
        vec![vec![
            Value::Text("fallback".into()),
            Value::Text("yes".into()),
            Value::Int(42),
            Value::Text("abc".into()),
            Value::Text("XYZ".into()),
            Value::Int(5),
            Value::Text("hi".into()),
            Value::Text("bcd".into()),
            Value::Text("def".into()),
            Value::Text("a-b".into()),
            Value::Null,
            Value::Text("baz bar baz".into()),
            Value::Text("hello".into()),
            Value::Bool(true),
        ]]
    );

    // Window ROW_NUMBER(), VEC_FromText / VEC_DISTANCE_COSINE + Vamana pushdown, MATCH ... AGAINST + BM25 pushdown
    t.exec(
        "CREATE TABLE docs (
            id INT PRIMARY KEY,
            grp TEXT NOT NULL,
            body TEXT NOT NULL,
            emb VECTOR(3) NOT NULL
        );",
    );
    t.exec("CREATE INDEX idx_docs_body ON docs (body) USING bm25;");
    t.exec("CREATE INDEX idx_docs_emb ON docs (emb) USING vamana;");
    t.exec(
        "INSERT INTO docs VALUES
            (1, 'a', 'rust systems database storage engine', VEC_FromText('[1.0, 0.0, 0.0]')),
            (2, 'a', 'garden flowers spring tulips', VEC_FromText('[0.0, 1.0, 0.0]')),
            (3, 'b', 'fast rust sql query optimizer', VEC_FromText('[0.9, 0.1, 0.0]'));",
    );

    assert_eq!(
        t.rows(
            "SELECT id, ROW_NUMBER() OVER (PARTITION BY grp ORDER BY id DESC) AS rn
             FROM docs ORDER BY id ASC;",
        ),
        vec![
            vec![Value::Int(1), Value::Int(2)],
            vec![Value::Int(2), Value::Int(1)],
            vec![Value::Int(3), Value::Int(1)],
        ]
    );

    let vec_plan = match t.exec(
        "EXPLAIN SELECT id, VEC_DISTANCE_COSINE(emb, VEC_FromText('[1.0, 0.0, 0.0]')) AS dist
         FROM docs ORDER BY dist ASC LIMIT 2;",
    ) {
        ExecResult::Explain(p) => p,
        other => panic!("expected Explain, got {other:?}"),
    };
    assert!(
        vec_plan.contains("VamanaIndexScan"),
        "expected VamanaIndexScan pushdown, got:\n{vec_plan}"
    );
    let vec_rows = t.rows(
        "SELECT id, VEC_DISTANCE_COSINE(emb, VEC_FromText('[1.0, 0.0, 0.0]')) AS dist
         FROM docs ORDER BY dist ASC LIMIT 2;",
    );
    assert_eq!(vec_rows[0][0], Value::Int(1));
    assert_eq!(vec_rows[1][0], Value::Int(3));
    if let Value::Float(d0) = vec_rows[0][1] {
        assert!(d0.abs() < 1e-5, "expected ~0 cosine distance, got {d0}");
    } else {
        panic!("expected float cosine distance");
    }

    let bm25_plan = match t.exec(
        "EXPLAIN SELECT id FROM docs
         WHERE MATCH(body) AGAINST('rust' IN NATURAL LANGUAGE MODE) > 0
         ORDER BY MATCH(body) AGAINST('rust' IN NATURAL LANGUAGE MODE) DESC LIMIT 2;",
    ) {
        ExecResult::Explain(p) => p,
        other => panic!("expected Explain, got {other:?}"),
    };
    assert!(
        bm25_plan.contains("Bm25IndexScan"),
        "expected Bm25IndexScan pushdown, got:\n{bm25_plan}"
    );
    let bm25_rows = t.rows(
        "SELECT id FROM docs
         WHERE MATCH(body) AGAINST('rust' IN BOOLEAN MODE) > 0
         ORDER BY MATCH(body) AGAINST('rust' IN BOOLEAN MODE) DESC LIMIT 2;",
    );
    assert_eq!(bm25_rows.len(), 2);
    assert!(bm25_rows.iter().all(|r| r[0] != Value::Int(2)));
}
