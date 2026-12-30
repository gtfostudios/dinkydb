//! Deterministic differential fuzz oracle comparing `dinkydb` (in-memory and spill modes)
//! against bundled SQLite (`rusqlite`) across randomized schemas, DML, transactions, joins,
//! aggregates, window functions, collations, set operations, and correlated subqueries.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dinkydb::{
    Database, DinkyConfig, DurabilityMode, ExecResult, NamedProfile, QueryEngine, Value,
};
use dinkydb_math::SplitMix64;
use rusqlite::types::ValueRef;
use rusqlite::Connection;

static FUZZ_SEQ: AtomicU64 = AtomicU64::new(1);

struct FuzzDir(PathBuf);

impl FuzzDir {
    fn new(seed: u64) -> Self {
        let id = FUZZ_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "dinkydb_sqlite_fuzz_{}_{}_{}",
            std::process::id(),
            seed,
            id
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn db_path(&self) -> PathBuf {
        self.0.join("fuzz.dinky")
    }
}

impl Drop for FuzzDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone)]
enum NormVal {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
}

impl PartialEq for NormVal {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Int(a), Self::Int(b)) => a == b,
            (Self::Float(a), Self::Float(b)) => (a - b).abs() < 1e-7,
            (Self::Int(a), Self::Float(b)) | (Self::Float(b), Self::Int(a)) => {
                ((*a as f64) - b).abs() < 1e-7
            }
            (Self::Text(a), Self::Text(b)) => a == b,
            _ => false,
        }
    }
}

fn norm_dinky(v: &Value) -> NormVal {
    match v {
        Value::Null => NormVal::Null,
        Value::Bool(b) => NormVal::Int(i64::from(*b)),
        Value::Int(i) => NormVal::Int(*i),
        Value::Float(f) => NormVal::Float(*f),
        Value::Text(s) => NormVal::Text(s.clone()),
        other => NormVal::Text(format!("{other:?}")),
    }
}

fn norm_sqlite(vr: ValueRef<'_>) -> NormVal {
    match vr {
        ValueRef::Null => NormVal::Null,
        ValueRef::Integer(i) => NormVal::Int(i),
        ValueRef::Real(f) => NormVal::Float(f),
        ValueRef::Text(b) => NormVal::Text(String::from_utf8_lossy(b).into_owned()),
        ValueRef::Blob(b) => NormVal::Text(format!("BLOB({})", b.len())),
    }
}

fn run_dinky(engine: &QueryEngine, sql: &str) -> Vec<Vec<NormVal>> {
    match engine
        .execute_sql(sql)
        .unwrap_or_else(|e| panic!("dinkydb failed on `{sql}`: {e}"))
    {
        ExecResult::Rows { rows, .. } => rows
            .iter()
            .map(|r| r.iter().map(norm_dinky).collect())
            .collect(),
        other => panic!("expected Rows from dinkydb for `{sql}`, got {other:?}"),
    }
}

fn run_sqlite(conn: &Connection, sql: &str) -> Vec<Vec<NormVal>> {
    let mut stmt = conn
        .prepare(sql)
        .unwrap_or_else(|e| panic!("sqlite prepare failed on `{sql}`: {e}"));
    let col_count = stmt.column_count();
    stmt.query_map([], |row| {
        let mut out = Vec::with_capacity(col_count);
        for c in 0..col_count {
            out.push(norm_sqlite(row.get_ref(c)?));
        }
        Ok(out)
    })
    .unwrap_or_else(|e| panic!("sqlite query failed on `{sql}`: {e}"))
    .map(|r| r.unwrap())
    .collect()
}

fn assert_rows_eq(sql: &str, seed: u64, mode: &str, got: &[Vec<NormVal>], exp: &[Vec<NormVal>]) {
    assert_eq!(
        got.len(),
        exp.len(),
        "seed={seed} mode={mode} row count mismatch for `{sql}`:\ngot={got:?}\nexp={exp:?}"
    );
    for (i, (gr, er)) in got.iter().zip(exp.iter()).enumerate() {
        assert_eq!(
            gr, er,
            "seed={seed} mode={mode} row {i} mismatch for `{sql}`:\ngot={got:?}\nexp={exp:?}"
        );
    }
}

fn exec_both(engine: &QueryEngine, conn: &Connection, sql: &str) {
    engine
        .execute_sql(sql)
        .unwrap_or_else(|e| panic!("dinkydb exec failed on `{sql}`: {e}"));
    conn.execute_batch(sql)
        .unwrap_or_else(|e| panic!("sqlite exec failed on `{sql}`: {e}"));
}

#[test]
fn sqlite_differential_fuzz_oracle() {
    let seeds: u64 = std::env::var("DINKY_FUZZ_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);

    let names = [
        "Alpha", "alpha", "BETA", "beta", "gamma ", "gamma", "Delta", "echo",
    ];
    let cats = ["catA", "catB", "catC", "catD"];

    for seed in 1..=seeds {
        let mut rng = SplitMix64::new(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
        let dir = FuzzDir::new(seed);
        let mut cfg = DinkyConfig::for_profile(NamedProfile::EphemeralCache);
        cfg.durability = DurabilityMode::CheckpointSync;
        let db = Database::open(dir.db_path(), cfg).unwrap();
        let engine = db.query_engine();
        let conn = Connection::open_in_memory().unwrap();
        // Align SQLite ASCII LIKE with standard case-sensitive LIKE semantics.
        conn.execute_batch("PRAGMA case_sensitive_like = ON;")
            .unwrap();

        let ddl = "
            CREATE TABLE t1 (id INT PRIMARY KEY, grp INT NOT NULL, val INT, label TEXT NOT NULL, pad TEXT NOT NULL);
            CREATE TABLE t2 (id INT PRIMARY KEY, fk_grp INT NOT NULL, tag TEXT NOT NULL, bonus INT);
            CREATE INDEX idx_t1_grp ON t1(grp);
        ";
        exec_both(&engine, &conn, ddl);

        let n1 = 15 + (rng.next_u64() as usize % 20);
        let mut t1_state: BTreeMap<i64, ()> = BTreeMap::new();
        for i in 1..=n1 as i64 {
            let grp = (rng.next_u64() % 5) as i64;
            let val_sql = if rng.next_u64() % 5 == 0 {
                "NULL".to_string()
            } else {
                (((rng.next_u64() % 200) as i64) - 50).to_string()
            };
            let label = names[rng.next_u64() as usize % names.len()];
            let pad = format!("p{seed}_{i}_x");
            let ins = format!("INSERT INTO t1 VALUES ({i}, {grp}, {val_sql}, '{label}', '{pad}');");
            exec_both(&engine, &conn, &ins);
            t1_state.insert(i, ());
        }

        let n2 = 8 + (rng.next_u64() as usize % 12);
        for i in 1..=n2 as i64 {
            let fk_grp = (rng.next_u64() % 6) as i64;
            let tag = cats[rng.next_u64() as usize % cats.len()];
            let bonus_sql = if rng.next_u64() % 4 == 0 {
                "NULL".to_string()
            } else {
                ((rng.next_u64() % 50) as i64).to_string()
            };
            let ins = format!("INSERT INTO t2 VALUES ({i}, {fk_grp}, '{tag}', {bonus_sql});");
            exec_both(&engine, &conn, &ins);
        }

        // Apply random DML + savepoint rollback mutations on both engines.
        for _ in 0..4 {
            let target = 1 + (rng.next_u64() as i64 % n1 as i64);
            let new_val = ((rng.next_u64() % 100) as i64) - 20;
            exec_both(
                &engine,
                &conn,
                &format!("UPDATE t1 SET val = {new_val} WHERE id = {target};"),
            );
        }
        exec_both(
            &engine,
            &conn,
            "BEGIN; SAVEPOINT sp1; DELETE FROM t1 WHERE id = 1; ROLLBACK TO SAVEPOINT sp1; COMMIT;",
        );
        let del_id = n1 as i64;
        exec_both(
            &engine,
            &conn,
            &format!("DELETE FROM t1 WHERE id = {del_id};"),
        );

        let lo = ((rng.next_u64() % 40) as i64) - 20;
        let hi = lo + 20 + (rng.next_u64() % 60) as i64;
        let grp_pick = (rng.next_u64() % 5) as i64;
        let grp_pick2 = (rng.next_u64() % 5) as i64;
        let lim = 3 + (rng.next_u64() % 8);
        let off = rng.next_u64() % 3;

        let queries = vec![
            // 1. WHERE / BETWEEN / IS NOT NULL / CASE
            format!(
                "SELECT id, grp, CASE WHEN val > 10 THEN 'hi' WHEN val IS NULL THEN 'na' ELSE 'lo' END FROM t1 WHERE val BETWEEN {lo} AND {hi} OR grp = {grp_pick} ORDER BY id ASC;"
            ),
            // 2. IN list + LIKE
            format!(
                "SELECT id, label FROM t1 WHERE grp IN ({grp_pick}, {grp_pick2}) AND label LIKE '%a%' ORDER BY id ASC LIMIT {lim} OFFSET {off};"
            ),
            // 3. INNER JOIN
            "SELECT t1.id, t2.id, t2.tag FROM t1 INNER JOIN t2 ON t1.grp = t2.fk_grp ORDER BY t1.id ASC, t2.id ASC;"
                .to_string(),
            // 4. LEFT JOIN with explicit NULLS FIRST on tie-breaker
            "SELECT t1.id, t2.id, t2.bonus FROM t1 LEFT JOIN t2 ON t1.grp = t2.fk_grp ORDER BY t1.id ASC, t2.id ASC NULLS FIRST;"
                .to_string(),
            // 5. GROUP BY + HAVING + aggregates
            "SELECT grp, COUNT(*), SUM(val), MIN(val), MAX(val) FROM t1 GROUP BY grp HAVING COUNT(*) >= 1 ORDER BY grp ASC;"
                .to_string(),
            // 6. Window functions + ROWS frame
            "SELECT id, grp, ROW_NUMBER() OVER (PARTITION BY grp ORDER BY id ASC), RANK() OVER (ORDER BY grp ASC), DENSE_RANK() OVER (ORDER BY grp ASC), LAG(id, 1, -1) OVER (PARTITION BY grp ORDER BY id ASC), LEAD(id, 1, -2) OVER (PARTITION BY grp ORDER BY id ASC), SUM(COALESCE(val, 0)) OVER (PARTITION BY grp ORDER BY id ASC ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING) FROM t1 ORDER BY id ASC;"
                .to_string(),
            // 7. Collations: NOCASE, BINARY, RTRIM
            "SELECT id, label FROM t1 ORDER BY label COLLATE NOCASE ASC, id ASC;".to_string(),
            "SELECT id, label FROM t1 ORDER BY label COLLATE BINARY ASC, id ASC;".to_string(),
            "SELECT id FROM t1 WHERE label COLLATE RTRIM = 'gamma' ORDER BY id ASC;".to_string(),
            // 8. Set ops: UNION, UNION ALL, INTERSECT, EXCEPT
            "SELECT grp FROM t1 UNION SELECT fk_grp FROM t2 ORDER BY grp ASC;".to_string(),
            "SELECT grp FROM t1 UNION ALL SELECT fk_grp FROM t2 ORDER BY grp ASC;".to_string(),
            "SELECT grp FROM t1 INTERSECT SELECT fk_grp FROM t2 ORDER BY grp ASC;".to_string(),
            "SELECT grp FROM t1 EXCEPT SELECT fk_grp FROM t2 ORDER BY grp ASC;".to_string(),
            // 9. Correlated EXISTS + IN (SELECT ...)
            "SELECT id FROM t1 WHERE EXISTS (SELECT 1 FROM t2 WHERE t2.fk_grp = t1.grp AND t2.bonus IS NOT NULL) ORDER BY id ASC;"
                .to_string(),
            "SELECT id FROM t1 WHERE grp IN (SELECT fk_grp FROM t2 WHERE tag = 'catA') ORDER BY id ASC;"
                .to_string(),
            // 10. Non-empty AVG check (excludes NULLs)
            "SELECT grp, AVG(CAST(val AS FLOAT)) FROM t1 WHERE val IS NOT NULL GROUP BY grp ORDER BY grp ASC;"
                .to_string(),
            // 11. DESC ordering on non-null key
            format!(
                "SELECT id, grp FROM t1 ORDER BY grp DESC, id ASC LIMIT {lim};"
            ),
        ];

        // Compare normal mode and forced low-memory spill mode against SQLite.
        for (mode_name, mem_bytes) in [("normal", 16 * 1024 * 1024usize), ("spill", 1024usize)] {
            engine.set_work_mem_bytes(mem_bytes);
            for sql in &queries {
                let got = run_dinky(&engine, sql);
                let exp = run_sqlite(&conn, sql);
                assert_rows_eq(sql, seed, mode_name, &got, &exp);
            }
        }
    }
}
