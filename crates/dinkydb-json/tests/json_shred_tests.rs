//! Integration tests verifying `ShreddedJsonColumn` parity, compression ratio, pushed-down
//! subcolumnar filtering, JSONB `@>` containment, canonical reconstruction, and security caps.

use std::time::Instant;

use dinkydb_core::Value;
use dinkydb_json::{JsonError, ShredConfig, ShredType, ShreddedJsonColumn, MAX_DEPTH};
use dinkydb_json_tape::{Document, ParsedNumber, ValueKind, ValueRef};

/// Generates 10,000 realistic nested API telemetry documents with hot subcolumns, sparse
/// optional fields (<10%), explicit NULLs, arrays, empty objects, and polymorphic values.
fn generate_telemetry_docs(count: usize) -> Vec<String> {
    let services = ["auth-api", "billing", "edge-gw", "search-svc", "ingest"];
    let regions = [
        "ap-southeast-2",
        "us-west-2",
        "eu-central-1",
        "ap-northeast-1",
    ];
    let plans = ["free", "starter", "pro", "enterprise"];
    let methods = ["GET", "POST", "PUT", "DELETE"];
    let statuses = [
        200i64, 200, 200, 201, 204, 304, 400, 401, 404, 429, 500, 503,
    ];
    let paths = [
        "/v2/accounts/me",
        "/v2/events/batch",
        "/v2/billing/invoices",
        "/v2/search/hybrid",
        "/v2/health/ready",
        "/v2/assets/manifest",
        "/v2/sessions/refresh",
        "/v2/webhooks/dispatch",
    ];
    let err_codes = ["TIMEOUT", "RATE_LIMIT", "BAD_TOKEN", "UPSTREAM_502"];

    let mut docs = Vec::with_capacity(count);
    for i in 0..count {
        let svc = services[i % services.len()];
        let reg = regions[(i * 3) % regions.len()];
        let plan = plans[(i * 7) % plans.len()];
        let method = methods[(i * 5) % methods.len()];
        let status = statuses[(i * 11) % statuses.len()];
        let http_path = paths[(i * 13) % paths.len()];
        let user_id = 10_000 + ((i * 29) % 400) as i64;
        let latency_ms = ((12 + (i * 17) % 350) as f64) / 10.0;
        let bytes_sent = 256 + ((i * 97) % 64_000) as i64;
        let delta_ms = ((i % 21) as i64) - 10;
        let cached = (i % 3) == 0;
        let authed = (i % 9) != 0;

        let mut extra = String::new();

        // Explicit JSON null on ~20% of rows for a promoted text column.
        if i % 5 == 0 {
            extra.push_str(",\"client_note\":null");
        } else {
            let note = if i % 2 == 0 { "ok" } else { "mobile-sdk" };
            extra.push_str(&format!(",\"client_note\":\"{note}\""));
        }

        // Sparse optional error object (~6% < 10% threshold -> stays in sparse tail).
        if i % 17 == 0 {
            let ec = err_codes[(i / 17) % err_codes.len()];
            extra.push_str(&format!(
                ",\"error\":{{\"code\":\"{ec}\",\"retry_count\":{}}}",
                (i % 4) + 1
            ));
        }

        // Sparse debug trace (~4% < 10% threshold -> sparse tail).
        if i % 25 == 0 {
            extra.push_str(&format!(",\"debug\":{{\"trace_id\":\"tr-{:06}\"}}", i));
        }

        // Polymorphic field (~30% present, mixing int, string, bool -> stays in sparse tail).
        match i % 10 {
            0 => extra.push_str(&format!(",\"extra\":{{\"variant\":{}}}", (i / 10) % 5)),
            1 => extra.push_str(",\"extra\":{\"variant\":\"legacy\"}"),
            2 => extra.push_str(",\"extra\":{\"variant\":true}"),
            _ => {}
        }

        // Array tail (~15% present -> stays in sparse tail).
        if i % 7 == 0 {
            let tag2 = if i % 14 == 0 { "edge" } else { "batch" };
            extra.push_str(&format!(",\"tags\":[\"prod\",\"{tag2}\"]"));
        }

        // Empty object (~8% present -> preserved losslessly).
        if i % 13 == 0 {
            extra.push_str(",\"meta\":{}");
        }

        // Sparse optional field inside a hot nested object.
        let user_role = if i % 20 == 0 {
            ",\"role\":\"admin\""
        } else {
            ""
        };

        docs.push(format!(
            "{{\"ts\":{},\"service\":\"{svc}\",\"region\":\"{reg}\",\
\"user\":{{\"id\":{user_id},\"plan\":\"{plan}\"{user_role}}},\
\"http\":{{\"method\":\"{method}\",\"status\":{status},\"path\":\"{http_path}\"}},\
\"metrics\":{{\"latency_ms\":{latency_ms:.1},\"bytes_sent\":{bytes_sent},\"delta_ms\":{delta_ms}}},\
\"flags\":{{\"cached\":{cached},\"authenticated\":{authed}}}{extra}}}",
            1_735_000_000i64 + (i as i64) * 2
        ));
    }
    docs
}

fn raw_extract_path(root: &ValueRef<'_, '_>, path: &str) -> Option<Value> {
    let mut cur = *root;
    for seg in path.split('.') {
        cur = cur.get(seg)?;
    }
    match cur.kind() {
        ValueKind::Null => Some(Value::Null),
        ValueKind::Bool => Some(Value::Bool(cur.as_bool()?)),
        ValueKind::Number => match cur.as_number()? {
            ParsedNumber::Int(i) => Some(Value::Int(i)),
            ParsedNumber::Uint(u) => match i64::try_from(u) {
                Ok(i) => Some(Value::Int(i)),
                Err(_) => Some(Value::Text(u.to_string())),
            },
            ParsedNumber::Float(f) => Some(Value::Float(f)),
        },
        ValueKind::String => Some(Value::Text(cur.as_str()?.to_owned())),
        ValueKind::Array | ValueKind::Object => Some(Value::Text(cur.to_json(false))),
    }
}

#[test]
fn ten_thousand_telemetry_docs_parity_compression_and_filters() {
    let docs = generate_telemetry_docs(10_000);
    let doc_refs: Vec<&str> = docs.iter().map(String::as_str).collect();

    let t_build = Instant::now();
    let col = ShreddedJsonColumn::from_json_docs(&doc_refs, ShredConfig::default())
        .expect("shred 10k docs");
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(col.row_count(), 10_000);
    let shredded = col.shredded_paths();
    let shredded_names: Vec<&str> = shredded.iter().map(|&(p, _)| p).collect();

    // Hot consistent scalar paths must be auto-promoted with expected types.
    for (expected_path, expected_ty) in [
        ("ts", ShredType::Int),
        ("service", ShredType::Text),
        ("region", ShredType::Text),
        ("user.id", ShredType::Int),
        ("user.plan", ShredType::Text),
        ("http.method", ShredType::Text),
        ("http.status", ShredType::Int),
        ("http.path", ShredType::Text),
        ("metrics.latency_ms", ShredType::Float),
        ("metrics.bytes_sent", ShredType::Int),
        ("metrics.delta_ms", ShredType::Int),
        ("flags.cached", ShredType::Bool),
        ("flags.authenticated", ShredType::Bool),
        ("client_note", ShredType::Text),
    ] {
        assert!(
            shredded.contains(&(expected_path, expected_ty)),
            "expected ({expected_path}, {expected_ty:?}) in {shredded:?}"
        );
    }

    // Rare, polymorphic, array, and empty-object paths must NOT be promoted.
    for tail_path in [
        "error.code",
        "error.retry_count",
        "debug.trace_id",
        "extra.variant",
        "tags",
        "meta",
        "user.role",
    ] {
        assert!(
            !shredded_names.contains(&tail_path),
            "tail path {tail_path} should stay sparse"
        );
    }

    // Compression ratio must exceed 3.0x on realistic telemetry JSON.
    let ratio = col.compression_ratio();
    println!(
        "dinkydb-json 10k telemetry: raw={} B, encoded={} B, ratio={:.2}x, promoted={} cols, build={:.1} ms",
        col.raw_bytes(),
        col.encoded_bytes(),
        ratio,
        shredded.len(),
        build_ms
    );
    assert!(
        ratio > 3.0,
        "expected compression ratio > 3.0, got {ratio:.2}x"
    );

    // 100% exact extract_path parity across promoted AND sparse/polymorphic/array paths.
    let check_paths = [
        "ts",
        "service",
        "region",
        "user.id",
        "user.plan",
        "user.role",
        "http.method",
        "http.status",
        "http.path",
        "metrics.latency_ms",
        "metrics.bytes_sent",
        "metrics.delta_ms",
        "flags.cached",
        "flags.authenticated",
        "client_note",
        "error.code",
        "error.retry_count",
        "debug.trace_id",
        "extra.variant",
        "tags",
        "meta",
        "does.not.exist",
    ];
    let parsed_docs: Vec<Document<'_>> = doc_refs
        .iter()
        .map(|s| Document::parse(s).expect("parse raw"))
        .collect();

    for (row_id, raw_doc) in parsed_docs.iter().enumerate() {
        let root = raw_doc.root();
        for &p in &check_paths {
            let expected = raw_extract_path(&root, p);
            let actual = col.extract_path(row_id, p);
            assert_eq!(actual, expected, "mismatch row={row_id} path={p}");
        }
    }

    // Verify 100% lossless canonical JSON reconstruction across all 10,000 rows.
    for (row_id, raw_doc) in parsed_docs.iter().enumerate() {
        let rebuilt_str = col.reconstruct_doc(row_id);
        let rebuilt_doc = Document::parse(&rebuilt_str).unwrap_or_else(|e| {
            panic!("invalid reconstructed JSON at row {row_id}: {e}: {rebuilt_str}")
        });
        assert!(
            raw_doc.root().structural_eq(&rebuilt_doc.root()),
            "structural mismatch at row {row_id}:\norig={}\nrebuilt={rebuilt_str}",
            doc_refs[row_id]
        );
    }

    // Pushed-down filter_path_eq_text (promoted + sparse).
    let t_eq = Instant::now();
    let eq_hits = col.filter_path_eq_text("user.plan", "enterprise");
    let eq_us = t_eq.elapsed().as_secs_f64() * 1e6;
    let eq_expected: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            (d.root().get("user")?.get("plan")?.as_str()? == "enterprise").then_some(i as u32)
        })
        .collect();
    assert_eq!(eq_hits, eq_expected);

    let sparse_eq = col.filter_path_eq_text("error.code", "RATE_LIMIT");
    let sparse_eq_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            (d.root().get("error")?.get("code")?.as_str()? == "RATE_LIMIT").then_some(i as u32)
        })
        .collect();
    assert_eq!(sparse_eq, sparse_eq_exp);

    // Pushed-down filter_path_range_i64 (positive + negative signed ranges + sparse int).
    let t_rng = Instant::now();
    let rng_hits = col.filter_path_range_i64("http.status", 400, 499);
    let rng_us = t_rng.elapsed().as_secs_f64() * 1e6;
    let rng_expected: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            let st = d.root().get("http")?.get("status")?.as_i64()?;
            (400..=499).contains(&st).then_some(i as u32)
        })
        .collect();
    assert_eq!(rng_hits, rng_expected);

    let neg_hits = col.filter_path_range_i64("metrics.delta_ms", -5, -1);
    let neg_expected: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            let v = d.root().get("metrics")?.get("delta_ms")?.as_i64()?;
            (-5..=-1).contains(&v).then_some(i as u32)
        })
        .collect();
    assert_eq!(neg_hits, neg_expected);

    let sparse_rng = col.filter_path_range_i64("error.retry_count", 2, 3);
    let sparse_rng_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            let v = d.root().get("error")?.get("retry_count")?.as_i64()?;
            (2..=3).contains(&v).then_some(i as u32)
        })
        .collect();
    assert_eq!(sparse_rng, sparse_rng_exp);

    // Pushed-down filter_path_like_text (prefix, suffix, contains, wildcard _, sparse).
    let t_like = Instant::now();
    let like_hits = col.filter_path_like_text("http.path", "%/billing/%");
    let like_us = t_like.elapsed().as_secs_f64() * 1e6;
    let like_expected: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            d.root()
                .get("http")?
                .get("path")?
                .as_str()?
                .contains("/billing/")
                .then_some(i as u32)
        })
        .collect();
    assert_eq!(like_hits, like_expected);

    let like_prefix = col.filter_path_like_text("region", "ap-%");
    let like_prefix_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            d.root()
                .get("region")?
                .as_str()?
                .starts_with("ap-")
                .then_some(i as u32)
        })
        .collect();
    assert_eq!(like_prefix, like_prefix_exp);

    let like_sparse = col.filter_path_like_text("debug.trace_id", "tr-000%0");
    let like_sparse_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            let s = d.root().get("debug")?.get("trace_id")?.as_str()?;
            (s.starts_with("tr-000") && s.ends_with('0')).then_some(i as u32)
        })
        .collect();
    assert_eq!(like_sparse, like_sparse_exp);

    // JSONB @> containment operator across nested scalars, bools, nulls, arrays, and empty objs.
    let t_contains = Instant::now();
    let probe1 = r#"{"user":{"plan":"pro"},"http":{"status":200},"flags":{"cached":true}}"#;
    let c1 = col.filter_contains(probe1).expect("contains probe1");
    let c_us = t_contains.elapsed().as_secs_f64() * 1e6;
    let c1_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            let r = d.root();
            let ok = r.get("user")?.get("plan")?.as_str()? == "pro"
                && r.get("http")?.get("status")?.as_i64()? == 200
                && r.get("flags")?.get("cached")?.as_bool()?;
            ok.then_some(i as u32)
        })
        .collect();
    assert_eq!(c1, c1_exp);

    // Array + scalar combined containment.
    let probe2 = r#"{"tags":["edge","prod"],"flags":{"authenticated":true}}"#;
    let c2 = col.filter_contains(probe2).expect("contains probe2");
    let c2_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            let r = d.root();
            let authed = r.get("flags")?.get("authenticated")?.as_bool()?;
            let tags = r.get("tags")?;
            let has_edge = tags.elements().any(|e| e.as_str() == Some("edge"));
            let has_prod = tags.elements().any(|e| e.as_str() == Some("prod"));
            (authed && has_edge && has_prod).then_some(i as u32)
        })
        .collect();
    assert_eq!(c2, c2_exp);

    // Explicit null containment.
    let c_null = col
        .filter_contains(r#"{"client_note":null}"#)
        .expect("contains null");
    let c_null_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| d.root().get("client_note")?.is_null().then_some(i as u32))
        .collect();
    assert_eq!(c_null, c_null_exp);

    // Empty object containment matches rows where `"meta"` is `{}` (and `"user"` is any object).
    let c_meta = col
        .filter_contains(r#"{"meta":{}}"#)
        .expect("contains empty meta");
    let c_meta_exp: Vec<u32> = parsed_docs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| {
            (d.root().get("meta")?.kind() == ValueKind::Object).then_some(i as u32)
        })
        .collect();
    assert_eq!(c_meta, c_meta_exp);

    let c_user_obj = col
        .filter_contains(r#"{"user":{}}"#)
        .expect("contains user obj");
    assert_eq!(c_user_obj.len(), 10_000);

    // Polymorphic scalar containment matches only rows with that exact type.
    let c_poly_str = col
        .filter_contains(r#"{"extra":{"variant":"legacy"}}"#)
        .expect("poly str");
    assert_eq!(c_poly_str.len(), 1_000);
    let c_poly_bool = col
        .filter_contains(r#"{"extra":{"variant":true}}"#)
        .expect("poly bool");
    assert_eq!(c_poly_bool.len(), 1_000);
    let c_poly_int = col
        .filter_contains(r#"{"extra":{"variant":3}}"#)
        .expect("poly int");
    assert_eq!(c_poly_int.len(), 200);

    // Empty root object matches every JSON object row.
    assert_eq!(col.filter_contains("{}").unwrap().len(), 10_000);

    println!(
        "dinkydb-json query latencies (debug): eq_text={eq_us:.0} us ({} hits), range_i64={rng_us:.0} us ({} hits), like_text={like_us:.0} us ({} hits), contains={c_us:.0} us ({} hits)",
        eq_hits.len(),
        rng_hits.len(),
        like_hits.len(),
        c1.len()
    );
}

#[test]
fn depth_cap_and_config_validation() {
    let mut deep = String::new();
    for _ in 0..=MAX_DEPTH {
        deep.push_str("{\"a\":");
    }
    deep.push('1');
    for _ in 0..=MAX_DEPTH {
        deep.push('}');
    }
    let res = ShreddedJsonColumn::from_json_docs(&[deep.as_str()], ShredConfig::default());
    assert!(
        matches!(
            res,
            Err(JsonError::Parse(_)) | Err(JsonError::MaxDepthExceeded { .. })
        ),
        "expected depth cap error, got {:?}",
        res.as_ref().err()
    );

    let bad_cfg = ShredConfig {
        min_presence_ratio: 1.5,
        ..ShredConfig::default()
    };
    assert!(matches!(
        ShreddedJsonColumn::from_json_docs(&["{}"], bad_cfg),
        Err(JsonError::InvalidConfig(_))
    ));
}

#[test]
fn edge_cases_wildcards_dots_extremes_and_non_object_roots() {
    // 1. Literal `%` and `_` in filter_path_eq_text must NOT behave as LIKE wildcards.
    let docs = [
        r#"{"pat":"100%_ok","x":{"a.b":1},"a":{"b":2}}"#,
        r#"{"pat":"10000xok","x":{"a.b":3},"a":{"b":4}}"#,
        r#"{"pat":"café_%","i":-9223372036854775808,"u":18446744073709551615}"#,
        r#"{"pat":"caféXX","i":9223372036854775807,"u":0}"#,
    ];
    let col = ShreddedJsonColumn::from_json_docs(
        &docs,
        ShredConfig {
            min_presence_ratio: 0.1,
            ..ShredConfig::default()
        },
    )
    .expect("shred edge cases");

    assert_eq!(col.filter_path_eq_text("pat", "100%_ok"), vec![0]);
    assert_eq!(col.filter_path_eq_text("pat", "café_%"), vec![2]);
    assert_eq!(col.filter_path_range_i64("i", i64::MIN, i64::MIN), vec![2]);
    assert_eq!(col.filter_path_range_i64("i", i64::MAX, i64::MAX), vec![3]);
    assert_eq!(
        col.extract_path(2, "u"),
        Some(Value::Text("18446744073709551615".into()))
    );

    // Keys containing literal dots must not collide with nested paths.
    for (row_id, raw) in docs.iter().enumerate() {
        let orig = Document::parse(raw).unwrap();
        let rebuilt_str = col.reconstruct_doc(row_id);
        let rebuilt = Document::parse(&rebuilt_str).unwrap();
        assert!(orig.root().structural_eq(&rebuilt.root()));
    }

    // 2. Non-object JSON roots and empty input.
    let empty = ShreddedJsonColumn::from_json_docs(&[], ShredConfig::default()).unwrap();
    assert_eq!(empty.row_count(), 0);
    assert_eq!(empty.compression_ratio(), 0.0);
    assert_eq!(empty.reconstruct_doc(0), "");
    assert_eq!(empty.extract_path(0, "a"), None);

    let mixed = ["42", "\"hello\"", "[1,2,3]", "null", "{\"k\":1}"];
    let col_m = ShreddedJsonColumn::from_json_docs(&mixed, ShredConfig::default()).unwrap();
    assert_eq!(col_m.reconstruct_doc(0), "42");
    assert_eq!(col_m.reconstruct_doc(1), "\"hello\"");
    assert_eq!(col_m.reconstruct_doc(2), "[1,2,3]");
    assert_eq!(col_m.reconstruct_doc(3), "null");
    assert_eq!(col_m.reconstruct_doc(4), "{\"k\":1}");
    assert_eq!(col_m.filter_contains("[3,1]").unwrap(), vec![2]);
    assert_eq!(col_m.filter_contains("{\"k\":1}").unwrap(), vec![4]);
}

#[test]
fn duplicate_keys_in_single_doc_deduplicate_cleanly() {
    let docs = [r#"{"k":1,"k":2,"nested":{"x":"old","x":"new"}}"#];
    let col = ShreddedJsonColumn::from_json_docs(&docs, ShredConfig::default()).unwrap();
    assert_eq!(col.extract_path(0, "k"), Some(Value::Int(2)));
    assert_eq!(
        col.extract_path(0, "nested.x"),
        Some(Value::Text("new".into()))
    );
}
