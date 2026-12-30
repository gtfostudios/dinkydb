use std::collections::BTreeMap;
use std::time::Instant;

use dinkydb_core::Value;
use dinkydb_ivm::{
    AggSpec, GroupKey, LiveJoinView, LiveJoinViewDef, LiveViewDef, LiveViewEngine, OrderedValue,
    RowFilter, ZSet,
};

/// Minimal deterministic xorshift64 PRNG so differential tests need zero extra crates.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

/// Independent from-scratch recomputation oracle for a single-table [`LiveViewDef`].
fn recompute_view(def: &LiveViewDef, base_rows: &[Vec<Value>]) -> Vec<(Vec<Value>, Vec<Value>)> {
    let mut groups: BTreeMap<GroupKey, Vec<&[Value]>> = BTreeMap::new();
    for row in base_rows {
        if let Some(filter) = &def.filter {
            if !filter.matches(row) {
                continue;
            }
        }
        let gk = GroupKey::from_row_cols(row, &def.group_by_cols);
        groups.entry(gk).or_default().push(row.as_slice());
    }

    let mut out = Vec::with_capacity(groups.len());
    for (gk, rows) in groups {
        let mut aggs = Vec::with_capacity(def.aggs.len());
        for (_, spec) in &def.aggs {
            let val = match spec {
                AggSpec::CountAll => Value::Int(rows.len() as i64),
                AggSpec::CountCol(col) => {
                    let c = rows
                        .iter()
                        .filter(|r| r.get(*col).is_some_and(|v| !matches!(v, Value::Null)))
                        .count() as i64;
                    Value::Int(c)
                }
                AggSpec::SumInt(col) => {
                    let mut sum: i128 = 0;
                    let mut count = 0usize;
                    for r in &rows {
                        if let Some(Value::Int(v)) = r.get(*col) {
                            sum += i128::from(*v);
                            count += 1;
                        }
                    }
                    if count == 0 {
                        Value::Null
                    } else {
                        Value::Int(sum as i64)
                    }
                }
                AggSpec::SumFloat(col) => {
                    let mut vals: Vec<f64> = rows
                        .iter()
                        .filter_map(|r| match r.get(*col) {
                            Some(Value::Float(f)) => Some(*f),
                            Some(Value::Int(i)) => Some(*i as f64),
                            _ => None,
                        })
                        .collect();
                    if vals.is_empty() {
                        Value::Null
                    } else {
                        vals.sort_by(f64::total_cmp);
                        let sum: f64 = vals.into_iter().sum();
                        Value::Float(if sum == 0.0 { 0.0 } else { sum })
                    }
                }
                AggSpec::AvgFloat(col) => {
                    let mut vals: Vec<f64> = rows
                        .iter()
                        .filter_map(|r| match r.get(*col) {
                            Some(Value::Float(f)) => Some(*f),
                            Some(Value::Int(i)) => Some(*i as f64),
                            _ => None,
                        })
                        .collect();
                    if vals.is_empty() {
                        Value::Null
                    } else {
                        vals.sort_by(f64::total_cmp);
                        let avg = vals.iter().sum::<f64>() / (vals.len() as f64);
                        Value::Float(if avg == 0.0 { 0.0 } else { avg })
                    }
                }
                AggSpec::Min(col) => rows
                    .iter()
                    .filter_map(|r| r.get(*col).filter(|v| !matches!(v, Value::Null)))
                    .map(|v| OrderedValue(v.clone()))
                    .min()
                    .map(OrderedValue::into_inner)
                    .unwrap_or(Value::Null),
                AggSpec::Max(col) => rows
                    .iter()
                    .filter_map(|r| r.get(*col).filter(|v| !matches!(v, Value::Null)))
                    .map(|v| OrderedValue(v.clone()))
                    .max()
                    .map(OrderedValue::into_inner)
                    .unwrap_or(Value::Null),
                AggSpec::CountWhereEq { col, target } => {
                    let c = rows
                        .iter()
                        .filter(|r| {
                            let actual = r.get(*col).cloned().unwrap_or(Value::Null);
                            OrderedValue(actual) == *target
                        })
                        .count() as i64;
                    Value::Int(c)
                }
            };
            aggs.push(val);
        }
        out.push((gk.to_values(), aggs));
    }
    out
}

fn assert_view_eq(actual: &[(Vec<Value>, Vec<Value>)], expected: &[(Vec<Value>, Vec<Value>)]) {
    assert_eq!(actual.len(), expected.len(), "group count mismatch");
    for ((ak, av), (ek, ev)) in actual.iter().zip(expected.iter()) {
        assert_eq!(ak, ek, "group key mismatch");
        assert_eq!(av.len(), ev.len(), "aggregate column count mismatch");
        for (idx, (a, e)) in av.iter().zip(ev.iter()).enumerate() {
            match (a, e) {
                (Value::Float(af), Value::Float(ef)) => {
                    let diff = (af - ef).abs();
                    let scale = af.abs().max(ef.abs()).max(1.0);
                    assert!(
                        diff <= 1e-9 * scale,
                        "float agg[{idx}] mismatch for group {ak:?}: actual={af}, expected={ef}, diff={diff}"
                    );
                }
                _ => assert_eq!(a, e, "agg[{idx}] mismatch for group {ak:?}"),
            }
        }
    }
}

fn recompute_join(
    def: &LiveJoinViewDef,
    left_rows: &[Vec<Value>],
    right_rows: &[Vec<Value>],
) -> Vec<(Vec<Value>, i64)> {
    let mut out = ZSet::new();
    for l in left_rows {
        if def.left_filter.as_ref().is_some_and(|f| !f.matches(l)) {
            continue;
        }
        let ljk = GroupKey::from_row_cols(l, &def.left_key_cols);
        for r in right_rows {
            if def.right_filter.as_ref().is_some_and(|f| !f.matches(r)) {
                continue;
            }
            let rjk = GroupKey::from_row_cols(r, &def.right_key_cols);
            if ljk == rjk {
                let mut combined = Vec::with_capacity(l.len() + r.len());
                combined.extend(l.iter().cloned());
                combined.extend(r.iter().cloned());
                out.insert(GroupKey::from_values(&combined), 1);
            }
        }
    }
    out.iter().map(|(k, w)| (k.to_values(), w)).collect()
}

fn random_event_row(rng: &mut Rng) -> Vec<Value> {
    let tenants = ["alpha", "beta", "gamma", "delta"];
    let tenant = Value::Text(tenants[rng.range(tenants.len())].to_string());
    let status = match rng.range(5) {
        0 => Value::Null,
        1..=2 => Value::Int(1),
        3 => Value::Int(2),
        _ => Value::Int(0),
    };
    let bytes = match rng.range(6) {
        0 => Value::Null,
        _ => Value::Int((rng.range(200) as i64) - 50),
    };
    let latency = match rng.range(6) {
        0 => Value::Null,
        _ => Value::Float((rng.range(500) as f64) * 0.25),
    };
    let priority = Value::Int(rng.range(5) as i64);
    vec![tenant, status, bytes, latency, priority]
}

#[test]
fn differential_single_table_all_aggs_600_ops() {
    let mut rng = Rng::new(0xD1AC_BEEF_1234_5678);
    let filter = RowFilter::or(
        RowFilter::and(
            RowFilter::ge(4, Value::Int(1)),
            RowFilter::ne(1, Value::Int(0)),
        ),
        RowFilter::eq(4, Value::Int(0)),
    );

    let def = LiveViewDef {
        name: "tenant_rollup".into(),
        source_table: "events".into(),
        filter: Some(filter),
        group_by_cols: vec![0],
        aggs: vec![
            ("cnt".into(), AggSpec::CountAll),
            ("cnt_bytes".into(), AggSpec::CountCol(2)),
            ("sum_bytes".into(), AggSpec::SumInt(2)),
            ("sum_lat".into(), AggSpec::SumFloat(3)),
            ("avg_lat".into(), AggSpec::AvgFloat(3)),
            ("min_bytes".into(), AggSpec::Min(2)),
            ("max_bytes".into(), AggSpec::Max(2)),
            ("min_lat".into(), AggSpec::Min(3)),
            ("max_lat".into(), AggSpec::Max(3)),
            (
                "ok_cnt".into(),
                AggSpec::CountWhereEq {
                    col: 1,
                    target: OrderedValue(Value::Int(1)),
                },
            ),
        ],
    };

    let mut base_rows: Vec<Vec<Value>> = (0..40).map(|_| random_event_row(&mut rng)).collect();
    let mut engine = LiveViewEngine::new();
    engine.register_view(def.clone(), &base_rows).unwrap();

    let initial = engine.query_view("tenant_rollup").unwrap();
    assert_view_eq(&initial, &recompute_view(&def, &base_rows));

    // Execute 650 random insert / update (delete+insert) / delete / multi-row batch operations.
    for step in 0..650 {
        let op = rng.range(10);
        let mut inserts = Vec::new();
        let mut deletes = Vec::new();

        if op < 4 || base_rows.is_empty() {
            // Insert 1..=3 rows.
            let n = 1 + rng.range(3);
            for _ in 0..n {
                let row = random_event_row(&mut rng);
                base_rows.push(row.clone());
                inserts.push(row);
            }
        } else if op < 7 {
            // Update an existing row (delete old + insert new).
            let idx = rng.range(base_rows.len());
            let old = base_rows.swap_remove(idx);
            let new_row = random_event_row(&mut rng);
            base_rows.push(new_row.clone());
            deletes.push(old);
            inserts.push(new_row);
        } else if op < 9 {
            // Delete 1..=2 existing rows (exercises MIN/MAX retraction and group disappearance).
            let n = (1 + rng.range(2)).min(base_rows.len());
            for _ in 0..n {
                let idx = rng.range(base_rows.len());
                deletes.push(base_rows.swap_remove(idx));
            }
        } else {
            // Same-batch canceling pair (insert x, delete x) plus a real insert.
            let transient = random_event_row(&mut rng);
            let kept = random_event_row(&mut rng);
            inserts.push(transient.clone());
            deletes.push(transient);
            inserts.push(kept.clone());
            base_rows.push(kept);
        }

        engine.apply_delta("events", &inserts, &deletes).unwrap();
        let actual = engine.query_view("tenant_rollup").unwrap();
        let expected = recompute_view(&def, &base_rows);
        assert_view_eq(&actual, &expected);

        // Exercise point lookup on first group when present.
        if step % 25 == 0 {
            if let Some((gk, gv)) = expected.first() {
                let point = engine.query_view_group("tenant_rollup", gk).unwrap();
                assert_view_eq(&[(gk.clone(), point)], &[(gk.clone(), gv.clone())]);
            }
        }
    }

    // Retract every remaining row and verify all groups disappear cleanly.
    let remaining = std::mem::take(&mut base_rows);
    engine.apply_delta("events", &[], &remaining).unwrap();
    assert_eq!(engine.query_view("tenant_rollup").unwrap(), Vec::new());
    assert_eq!(engine.group_count("tenant_rollup"), Some(0));

    // Re-insert into previously disappeared groups and verify clean resurrection.
    let reborn = vec![
        vec![
            Value::Text("alpha".into()),
            Value::Int(1),
            Value::Int(42),
            Value::Float(1.5),
            Value::Int(2),
        ],
        vec![
            Value::Text("alpha".into()),
            Value::Int(2),
            Value::Int(84),
            Value::Float(3.5),
            Value::Int(2),
        ],
    ];
    engine.apply_delta("events", &reborn, &[]).unwrap();
    assert_view_eq(
        &engine.query_view("tenant_rollup").unwrap(),
        &recompute_view(&def, &reborn),
    );
}

#[test]
fn differential_live_join_view_500_ops() {
    let mut rng = Rng::new(0xCAFE_BABE_9876_5432);
    let def = LiveJoinViewDef {
        name: "req_with_zone".into(),
        left_table: "requests".into(),
        right_table: "zones".into(),
        left_key_cols: vec![0],
        right_key_cols: vec![0],
        left_filter: Some(RowFilter::ge(1, Value::Int(1))),
        right_filter: Some(RowFilter::eq(2, Value::Bool(true))),
    };

    let gen_left = |r: &mut Rng| {
        vec![
            Value::Int(r.range(6) as i64),
            Value::Int(r.range(4) as i64),
            Value::Text(format!("p{}", r.range(3))),
        ]
    };
    let gen_right = |r: &mut Rng| {
        vec![
            Value::Int(r.range(6) as i64),
            Value::Text(format!("z{}", r.range(3))),
            Value::Bool(r.range(4) != 0),
        ]
    };

    let mut left_rows: Vec<Vec<Value>> = (0..15).map(|_| gen_left(&mut rng)).collect();
    let mut right_rows: Vec<Vec<Value>> = (0..10).map(|_| gen_right(&mut rng)).collect();

    let mut jv = LiveJoinView::new(def.clone(), &left_rows, &right_rows);
    assert_eq!(jv.query(), recompute_join(&def, &left_rows, &right_rows));

    for _ in 0..550 {
        let mut l_ins = Vec::new();
        let mut l_del = Vec::new();
        let mut r_ins = Vec::new();
        let mut r_del = Vec::new();

        match rng.range(3) {
            0 => {
                // Left-only delta.
                if rng.range(2) == 0 || left_rows.is_empty() {
                    let row = gen_left(&mut rng);
                    left_rows.push(row.clone());
                    l_ins.push(row);
                } else {
                    let idx = rng.range(left_rows.len());
                    l_del.push(left_rows.swap_remove(idx));
                }
            }
            1 => {
                // Right-only delta.
                if rng.range(2) == 0 || right_rows.is_empty() {
                    let row = gen_right(&mut rng);
                    right_rows.push(row.clone());
                    r_ins.push(row);
                } else {
                    let idx = rng.range(right_rows.len());
                    r_del.push(right_rows.swap_remove(idx));
                }
            }
            _ => {
                // Simultaneous both-side delta (exercises ΔA ⋈ ΔB term!).
                let lr = gen_left(&mut rng);
                left_rows.push(lr.clone());
                l_ins.push(lr);
                if !left_rows.is_empty() && rng.range(2) == 0 {
                    let idx = rng.range(left_rows.len());
                    l_del.push(left_rows.swap_remove(idx));
                }

                let rr = gen_right(&mut rng);
                right_rows.push(rr.clone());
                r_ins.push(rr);
                if !right_rows.is_empty() && rng.range(2) == 0 {
                    let idx = rng.range(right_rows.len());
                    r_del.push(right_rows.swap_remove(idx));
                }
            }
        }

        jv.apply_deltas(&l_ins, &l_del, &r_ins, &r_del);
        assert_eq!(jv.query(), recompute_join(&def, &left_rows, &right_rows));
    }
}

#[test]
fn engine_self_join_and_ungrouped_lifecycle() {
    let mut engine = LiveViewEngine::new();

    // Ungrouped global summary view.
    let global_def = LiveViewDef {
        name: "global_stats".into(),
        source_table: "edges".into(),
        filter: None,
        group_by_cols: vec![],
        aggs: vec![
            ("cnt".into(), AggSpec::CountAll),
            ("sum".into(), AggSpec::SumInt(1)),
        ],
    };
    engine.register_view(global_def, &[]).unwrap();
    assert_eq!(engine.query_view("global_stats").unwrap(), vec![]);

    // Self-join on column 0.
    let self_join_def = LiveJoinViewDef {
        name: "edge_pairs".into(),
        left_table: "edges".into(),
        right_table: "edges".into(),
        left_key_cols: vec![0],
        right_key_cols: vec![0],
        left_filter: None,
        right_filter: None,
    };
    engine
        .register_join_view(self_join_def.clone(), &[], &[])
        .unwrap();

    let mut rows = vec![
        vec![Value::Int(1), Value::Int(10)],
        vec![Value::Int(1), Value::Int(20)],
    ];
    engine.apply_delta("edges", &rows, &[]).unwrap();
    assert_eq!(
        engine.query_view("global_stats").unwrap(),
        vec![(vec![], vec![Value::Int(2), Value::Int(30)])]
    );
    assert_eq!(
        engine.query_join_view("edge_pairs").unwrap(),
        recompute_join(&self_join_def, &rows, &rows)
    );

    // Retract one row and insert a new key.
    let del = vec![rows.remove(0)];
    let ins = vec![vec![Value::Int(2), Value::Int(5)]];
    rows.extend(ins.clone());
    engine.apply_delta("edges", &ins, &del).unwrap();
    assert_eq!(
        engine.query_view("global_stats").unwrap(),
        vec![(vec![], vec![Value::Int(2), Value::Int(25)])]
    );
    assert_eq!(
        engine.query_join_view("edge_pairs").unwrap(),
        recompute_join(&self_join_def, &rows, &rows)
    );

    // Drop views and verify cleanup.
    assert!(engine.drop_view("global_stats"));
    assert!(engine.drop_join_view("edge_pairs"));
    assert!(engine.query_view("global_stats").is_none());
    assert!(engine.query_join_view("edge_pairs").is_none());
}

#[test]
fn dns_kpi_rollup_100k_rows_microsecond_queries() {
    const TOTAL_ROWS: usize = 100_000;
    const BATCH_SIZE: usize = 2_000;
    const QUERY_ITERS: u32 = 1_000;

    let qtypes = ["A", "AAAA", "HTTPS", "TXT", "MX"];
    let rcodes = [0i64, 0, 0, 0, 3, 2]; // Weighted toward NOERROR (0), plus NXDOMAIN (3) and SERVFAIL (2).

    let def = LiveViewDef {
        name: "dns_kpi_by_qtype_rcode".into(),
        source_table: "dns_logs".into(),
        filter: Some(RowFilter::ge(1, Value::Int(0))),
        group_by_cols: vec![0, 1],
        aggs: vec![
            ("queries".into(), AggSpec::CountAll),
            ("avg_latency_ms".into(), AggSpec::AvgFloat(2)),
            ("min_latency_ms".into(), AggSpec::Min(2)),
            ("max_latency_ms".into(), AggSpec::Max(2)),
            (
                "blocked".into(),
                AggSpec::CountWhereEq {
                    col: 3,
                    target: OrderedValue(Value::Int(1)),
                },
            ),
            ("bytes_total".into(), AggSpec::SumInt(4)),
        ],
    };

    let mut engine = LiveViewEngine::new();
    engine.register_view(def, &[]).unwrap();

    let mut rng = Rng::new(0x0000_D15C_A1B2_C3D4);
    let mut expected_total: i64 = 0;
    let mut expected_blocked: i64 = 0;
    let mut expected_bytes: i128 = 0;

    let ingest_start = Instant::now();
    let mut batch = Vec::with_capacity(BATCH_SIZE);
    for i in 0..TOTAL_ROWS {
        let qtype = qtypes[rng.range(qtypes.len())];
        let rcode = rcodes[rng.range(rcodes.len())];
        let latency_ms = ((rng.range(5000) + 1) as f64) * 0.1;
        let blocked = i64::from(rng.range(5) == 0);
        let bytes = 64 + (rng.range(512) as i64);

        expected_total += 1;
        expected_blocked += blocked;
        expected_bytes += i128::from(bytes);

        batch.push(vec![
            Value::Text(qtype.to_string()),
            Value::Int(rcode),
            Value::Float(latency_ms),
            Value::Int(blocked),
            Value::Int(bytes),
        ]);

        if batch.len() == BATCH_SIZE || i + 1 == TOTAL_ROWS {
            engine.apply_delta("dns_logs", &batch, &[]).unwrap();
            batch.clear();
        }
    }
    let ingest_elapsed = ingest_start.elapsed();

    // Verify materialized rollup totals match ground truth across all 100k rows.
    let rows = engine.query_view("dns_kpi_by_qtype_rcode").unwrap();
    assert_eq!(rows.len(), 15); // 5 qtypes * 3 distinct rcodes

    let mut actual_total = 0i64;
    let mut actual_blocked = 0i64;
    let mut actual_bytes = 0i128;
    for (_, vals) in &rows {
        if let Value::Int(c) = vals[0] {
            actual_total += c;
        }
        if let Value::Int(b) = vals[4] {
            actual_blocked += b;
        }
        if let Value::Int(bt) = vals[5] {
            actual_bytes += i128::from(bt);
        }
    }
    assert_eq!(actual_total, expected_total);
    assert_eq!(actual_blocked, expected_blocked);
    assert_eq!(actual_bytes, expected_bytes);

    // Measure incremental live delta latency (1 insert + 1 delete).
    let sample_row = vec![
        Value::Text("A".into()),
        Value::Int(0),
        Value::Float(12.5),
        Value::Int(1),
        Value::Int(128),
    ];
    let delta_start = Instant::now();
    engine
        .apply_delta("dns_logs", std::slice::from_ref(&sample_row), &[])
        .unwrap();
    engine
        .apply_delta("dns_logs", &[], std::slice::from_ref(&sample_row))
        .unwrap();
    let delta_elapsed = delta_start.elapsed();

    // Benchmark materialized query_view latency (zero base-table scanning).
    let query_start = Instant::now();
    let mut checksum = 0usize;
    for _ in 0..QUERY_ITERS {
        checksum += engine.query_view("dns_kpi_by_qtype_rcode").unwrap().len();
    }
    let query_elapsed = query_start.elapsed();
    assert_eq!(checksum, 15 * QUERY_ITERS as usize);

    let avg_query_us = query_elapsed.as_secs_f64() * 1_000_000.0 / f64::from(QUERY_ITERS);
    eprintln!(
        "DNS KPI 100k test: ingest={ingest_elapsed:?}, delta_roundtrip={delta_elapsed:?}, avg_query_view={avg_query_us:.2}us"
    );

    // Generous ceiling for unoptimized debug test builds; release builds run well under 5us.
    assert!(
        avg_query_us < 200.0,
        "query_view unexpectedly slow: {avg_query_us:.2}us"
    );
}
