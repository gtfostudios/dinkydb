use std::net::{IpAddr, Ipv4Addr};

use dinkydb_core::Value;
use dinkydb_sql::{
    parse_one, parse_sql, tokenize, BeginMode, BinaryOp, ConflictAction, DataType, Expr,
    FunctionArg, InsertSource, JoinType, Literal, NullsOrder, ParamRef, SchemaCatalog, SelectItem,
    SetExpr, SetOperator, SortOrder, Span, SqlError, Statement, StorageLayout, TableConstraint,
    TableFactor, TokenKind, TriggerEvent, TriggerTiming, UnaryOp,
};

#[test]
fn lex_comments_escapes_blobs_and_params() {
    let sql = "\
-- line comment
/* multi
   line */
SELECT 'it''s', X'DE ADbeEF', 42, 3.5, 1e-2, .25, ?, $1, ?2, \"col\"\"1\", `col``2`, a || b, a <> b, a != b;";
    let toks = tokenize(sql).unwrap();
    let kinds: Vec<&TokenKind> = toks.iter().map(|t| &t.kind).collect();

    assert!(kinds.contains(&&TokenKind::String("it's".into())));
    assert!(kinds.contains(&&TokenKind::Blob(vec![0xDE, 0xAD, 0xBE, 0xEF])));
    assert!(kinds.contains(&&TokenKind::Int(42)));
    assert!(kinds.contains(&&TokenKind::Float(3.5)));
    assert!(kinds.contains(&&TokenKind::Float(1e-2)));
    assert!(kinds.contains(&&TokenKind::Float(0.25)));
    assert!(kinds.contains(&&TokenKind::Placeholder));
    assert!(kinds.contains(&&TokenKind::IndexedParam(1)));
    assert!(kinds.contains(&&TokenKind::IndexedParam(2)));
    assert!(kinds.contains(&&TokenKind::Ident {
        name: "col\"1".into(),
        quoted: true
    }));
    assert!(kinds.contains(&&TokenKind::Ident {
        name: "col`2".into(),
        quoted: true
    }));
    assert!(kinds.contains(&&TokenKind::Concat));
    assert_eq!(
        kinds
            .iter()
            .filter(|k| matches!(k, TokenKind::NotEq))
            .count(),
        2
    );
}

#[test]
fn ddl_create_table_all_types_and_constraints() {
    let sql = "
        CREATE TABLE IF NOT EXISTS telemetry (
            id INT PRIMARY KEY,
            score DOUBLE NOT NULL DEFAULT 0.0 CHECK (score >= 0.0),
            label VARCHAR(64) UNIQUE DEFAULT 'ok',
            payload BLOB,
            active BOOLEAN NOT NULL DEFAULT true,
            ts TIMESTAMP NOT NULL DEFAULT 0,
            trace_id UUID DEFAULT '550e8400-e29b-41d4-a716-446655440000',
            client_ip IP DEFAULT '127.0.0.1',
            meta JSONB,
            embedding VECTOR(4),
            parent_id INTEGER REFERENCES telemetry(id),
            CONSTRAINT uq_label_ts UNIQUE (label, ts)
        ) STRICT USING COLUMNAR;
    ";
    let stmt = parse_one(sql).unwrap();
    let Statement::CreateTable(ct) = stmt else {
        panic!("expected CreateTable");
    };
    assert!(ct.if_not_exists);
    assert_eq!(ct.name, "telemetry");
    assert!(ct.strict);
    assert_eq!(ct.storage, Some(StorageLayout::Columnar));
    assert_eq!(ct.columns.len(), 11);
    assert_eq!(ct.columns[0].data_type, DataType::Int);
    assert!(ct.columns[0].primary_key);
    assert_eq!(ct.columns[1].data_type, DataType::Float);
    assert!(ct.columns[1].not_null);
    assert!(ct.columns[1].check.is_some());
    assert_eq!(ct.columns[2].data_type, DataType::Text);
    assert!(ct.columns[2].unique);
    assert_eq!(ct.columns[3].data_type, DataType::Blob);
    assert_eq!(ct.columns[4].data_type, DataType::Bool);
    assert_eq!(ct.columns[5].data_type, DataType::Timestamp);
    assert_eq!(ct.columns[6].data_type, DataType::Uuid);
    assert_eq!(ct.columns[7].data_type, DataType::Ip);
    assert_eq!(ct.columns[8].data_type, DataType::Jsonb);
    assert_eq!(ct.columns[9].data_type, DataType::Vector(4));
    assert_eq!(
        ct.columns[10].references.as_ref().unwrap().table,
        "telemetry"
    );
    assert_eq!(ct.constraints.len(), 1);
    assert!(matches!(
        &ct.constraints[0],
        TableConstraint::Unique { name: Some(n), columns } if n == "uq_label_ts" && columns.len() == 2
    ));

    let mut row_tbl =
        parse_one("CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT) USING ROW;").unwrap();
    if let Statement::CreateTable(ref mut t) = row_tbl {
        assert_eq!(t.storage, Some(StorageLayout::Row));
        assert_eq!(t.columns[0].name, "key");
        assert_eq!(t.columns[1].name, "value");
    } else {
        panic!("expected CreateTable");
    }
}

#[test]
fn ddl_drop_index_view_live_view_and_alter_db() {
    let sql = "
        DROP TABLE IF EXISTS old_logs;
        CREATE UNIQUE INDEX IF NOT EXISTS idx_ip_ts ON events (client_ip ASC, ts DESC) WHERE active = true;
        CREATE VIEW IF NOT EXISTS active_events AS SELECT * FROM events WHERE active = true;
        CREATE LIVE VIEW IF NOT EXISTS dns_kpi AS
            SELECT domain, COUNT(*) AS hits, SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END) AS blocked
            FROM dns_logs
            GROUP BY domain;
        DROP LIVE VIEW IF EXISTS dns_kpi;
        DROP VIEW active_events;
        ALTER DATABASE SET wal.sync_mode = 'group_commit';
    ";
    let stmts = parse_sql(sql).unwrap();
    assert_eq!(stmts.len(), 7);

    assert!(matches!(
        &stmts[0],
        Statement::DropTable(d) if d.if_exists && d.name == "old_logs"
    ));
    match &stmts[1] {
        Statement::CreateIndex(idx) => {
            assert!(idx.unique);
            assert!(idx.if_not_exists);
            assert_eq!(idx.columns.len(), 2);
            assert_eq!(idx.columns[0].order, Some(SortOrder::Asc));
            assert_eq!(idx.columns[1].order, Some(SortOrder::Desc));
            assert!(idx.where_clause.is_some());
        }
        _ => panic!("expected CreateIndex"),
    }
    assert!(matches!(
        &stmts[2],
        Statement::CreateView(v) if !v.live && v.if_not_exists && v.name == "active_events"
    ));
    assert!(matches!(
        &stmts[3],
        Statement::CreateView(v) if v.live && v.if_not_exists && v.name == "dns_kpi"
    ));
    assert!(matches!(
        &stmts[4],
        Statement::DropView(v) if v.live && v.if_exists && v.name == "dns_kpi"
    ));
    assert!(matches!(
        &stmts[5],
        Statement::DropView(v) if !v.live && !v.if_exists && v.name == "active_events"
    ));
    assert!(matches!(
        &stmts[6],
        Statement::AlterDatabase(a) if a.key == "wal.sync_mode"
            && a.value == Expr::Literal(Literal::Text("group_commit".into()))
    ));
}

#[test]
fn dml_upsert_returning_update_delete() {
    let upsert = "
        INSERT INTO counters (name, hits)
        VALUES ('alpha', 1), ('beta', 2)
        ON CONFLICT (name) DO UPDATE SET hits = counters.hits + excluded.hits WHERE hits < 100
        RETURNING name, hits AS new_hits;
    ";
    let Statement::Insert(ins) = parse_one(upsert).unwrap() else {
        panic!("expected Insert");
    };
    assert_eq!(ins.table, "counters");
    assert_eq!(ins.columns, vec!["name", "hits"]);
    assert!(matches!(ins.source, InsertSource::Values(ref rows) if rows.len() == 2));
    let oc = ins.on_conflict.unwrap();
    assert_eq!(oc.target, vec!["name"]);
    match oc.action {
        ConflictAction::DoUpdate {
            assignments,
            where_clause,
        } => {
            assert_eq!(assignments.len(), 1);
            assert_eq!(assignments[0].column, "hits");
            assert!(where_clause.is_some());
        }
        ConflictAction::DoNothing => panic!("expected DoUpdate"),
    }
    assert_eq!(ins.returning.len(), 2);

    let do_nothing = "INSERT counters VALUES ('gamma', 3) ON CONFLICT DO NOTHING;";
    let Statement::Insert(ins2) = parse_one(do_nothing).unwrap() else {
        panic!("expected Insert");
    };
    assert!(matches!(
        ins2.on_conflict.unwrap().action,
        ConflictAction::DoNothing
    ));

    let ins_sel = "INSERT INTO archive (id, name) SELECT id, name FROM active;";
    assert!(matches!(
        parse_one(ins_sel).unwrap(),
        Statement::Insert(i) if matches!(i.source, InsertSource::Query(_))
    ));

    let Statement::Update(upd) =
        parse_one("UPDATE counters SET hits = hits + 1, name = 'x' WHERE id = $1 RETURNING *;")
            .unwrap()
    else {
        panic!("expected Update");
    };
    assert_eq!(upd.assignments.len(), 2);
    assert!(upd.where_clause.is_some());
    assert_eq!(upd.returning, vec![SelectItem::Wildcard]);

    let Statement::Delete(del) =
        parse_one("DELETE FROM counters WHERE hits = 0 RETURNING name;").unwrap()
    else {
        panic!("expected Delete");
    };
    assert_eq!(del.table, "counters");
    assert!(del.where_clause.is_some());
    assert_eq!(del.returning.len(), 1);
}

#[test]
fn query_ctes_joins_window_functions_and_set_ops() {
    let sql = "
        WITH RECURSIVE tree (id, parent_id, depth) AS (
            SELECT id, parent_id, 0 FROM nodes WHERE parent_id IS NULL
            UNION ALL
            SELECT n.id, n.parent_id, t.depth + 1
            FROM nodes n
            INNER JOIN tree t ON n.parent_id = t.id
        ),
        ranked AS (
            SELECT
                t.*,
                ROW_NUMBER() OVER (PARTITION BY t.parent_id ORDER BY t.depth DESC NULLS LAST) AS rn,
                COALESCE(CAST(t.depth AS TEXT), '0') AS depth_txt
            FROM tree t
            LEFT JOIN meta m ON m.node_id = t.id
            RIGHT JOIN zones z ON z.id = m.zone_id
            FULL OUTER JOIN flags f ON f.id = z.id
            CROSS JOIN config c
        )
        SELECT DISTINCT id, depth_txt
        FROM ranked
        WHERE rn <= 5 AND id IN (1, 2, 3) AND id NOT IN (SELECT bad_id FROM blocklist)
          AND depth BETWEEN 0 AND 10 AND depth_txt LIKE '1%'
        GROUP BY id, depth_txt
        HAVING COUNT(*) >= 1 AND COUNT(DISTINCT id) > 0
        ORDER BY id ASC NULLS FIRST, depth_txt DESC
        LIMIT 25 OFFSET 50;
    ";
    let Statement::Query(q) = parse_one(sql).unwrap() else {
        panic!("expected Query");
    };
    let with = q.with.unwrap();
    assert!(with.recursive);
    assert_eq!(with.ctes.len(), 2);
    assert_eq!(with.ctes[0].columns, vec!["id", "parent_id", "depth"]);
    assert!(matches!(
        &with.ctes[0].query.body,
        SetExpr::SetOperation {
            op: SetOperator::Union,
            all: true,
            ..
        }
    ));

    let SetExpr::Select(sel) = &q.body else {
        panic!("expected Select");
    };
    assert!(sel.distinct);
    assert_eq!(sel.group_by.len(), 2);
    assert!(sel.having.is_some());
    assert_eq!(q.order_by.len(), 2);
    assert_eq!(q.order_by[0].nulls, Some(NullsOrder::First));
    assert!(q.limit.is_some());
    assert!(q.offset.is_some());

    // Verify all 4 join types on the second CTE.
    let SetExpr::Select(ranked_sel) = &with.ctes[1].query.body else {
        panic!("expected Select in ranked CTE");
    };
    assert_eq!(ranked_sel.from[0].joins.len(), 4);
    assert_eq!(ranked_sel.from[0].joins[0].join_type, JoinType::Left);
    assert_eq!(ranked_sel.from[0].joins[1].join_type, JoinType::Right);
    assert_eq!(ranked_sel.from[0].joins[2].join_type, JoinType::Full);
    assert_eq!(ranked_sel.from[0].joins[3].join_type, JoinType::Cross);
    assert!(matches!(
        &ranked_sel.from[0].relation,
        TableFactor::Table { name, alias: Some(a), .. } if name == "tree" && a == "t"
    ));

    // Verify window function & CAST parsing.
    match &ranked_sel.projection[1] {
        SelectItem::Expr {
            expr:
                Expr::FunctionCall {
                    name,
                    over: Some(ws),
                    ..
                },
            alias: Some(a),
        } => {
            assert_eq!(name, "ROW_NUMBER");
            assert_eq!(a, "rn");
            assert_eq!(ws.partition_by.len(), 1);
            assert_eq!(ws.order_by.len(), 1);
            assert_eq!(ws.order_by[0].order, Some(SortOrder::Desc));
            assert_eq!(ws.order_by[0].nulls, Some(NullsOrder::Last));
        }
        other => panic!("expected window function, got {other:?}"),
    }

    // Verify set op precedence: `a UNION b INTERSECT c EXCEPT d` == `(a UNION (b INTERSECT c)) EXCEPT d`.
    let Statement::Query(set_q) =
        parse_one("SELECT 1 UNION SELECT 2 INTERSECT SELECT 3 EXCEPT SELECT 4;").unwrap()
    else {
        panic!("expected Query");
    };
    match set_q.body {
        SetExpr::SetOperation {
            op: SetOperator::Except,
            left,
            ..
        } => match *left {
            SetExpr::SetOperation {
                op: SetOperator::Union,
                right,
                ..
            } => {
                assert!(matches!(
                    *right,
                    SetExpr::SetOperation {
                        op: SetOperator::Intersect,
                        ..
                    }
                ));
            }
            other => panic!("expected Union inside Except, got {other:?}"),
        },
        other => panic!("expected Except at top, got {other:?}"),
    }
}

#[test]
fn expression_precedence_case_params_and_between_and() {
    // `a OR b AND c = 1 + 2 * -3 AND x BETWEEN 10 AND 20 AND NOT y IS NULL`
    let sql = "SELECT CASE status WHEN 1 THEN 'ok' WHEN 2 THEN 'warn' ELSE 'err' END, \
               LEFT(name, 3), COUNT(*), ?, $2 \
               FROM t \
               WHERE a OR b AND c = 1 + 2 * -3 AND x BETWEEN 10 AND 20 AND NOT y IS NULL;";
    let Statement::Query(q) = parse_one(sql).unwrap() else {
        panic!("expected Query");
    };
    let SetExpr::Select(sel) = q.body else {
        panic!("expected Select");
    };
    assert!(matches!(
        &sel.projection[0],
        SelectItem::Expr {
            expr: Expr::Case {
                operand: Some(_),
                when_clauses,
                else_clause: Some(_),
            },
            ..
        } if when_clauses.len() == 2
    ));
    assert!(matches!(
        &sel.projection[1],
        SelectItem::Expr {
            expr: Expr::FunctionCall { name, .. },
            ..
        } if name == "left"
    ));
    assert!(matches!(
        &sel.projection[2],
        SelectItem::Expr {
            expr: Expr::FunctionCall { args, .. },
            ..
        } if args == &[FunctionArg::Wildcard]
    ));
    assert!(matches!(
        &sel.projection[3],
        SelectItem::Expr {
            expr: Expr::Param(ParamRef::Positional),
            ..
        }
    ));
    assert!(matches!(
        &sel.projection[4],
        SelectItem::Expr {
            expr: Expr::Param(ParamRef::Indexed(2)),
            ..
        }
    ));

    // Top-level WHERE must be OR with `a` on left.
    let Expr::Binary {
        op: BinaryOp::Or,
        left,
        right,
    } = sel.where_clause.unwrap()
    else {
        panic!("expected OR at top of WHERE");
    };
    assert!(matches!(*left, Expr::Column(c) if c.column == "a"));
    // Rightmost conjunct must be `NOT (y IS NULL)`.
    let Expr::Binary {
        op: BinaryOp::And,
        left: and_left,
        right: and_right,
    } = *right
    else {
        panic!("expected AND");
    };
    assert!(matches!(
        *and_right,
        Expr::Unary {
            op: UnaryOp::Not,
            expr,
        } if matches!(*expr, Expr::IsNull { negated: false, .. })
    ));
    // Verify `x BETWEEN 10 AND 20` parsed cleanly as a single node.
    let Expr::Binary {
        op: BinaryOp::And,
        left: cmp_left,
        right: between_node,
    } = *and_left
    else {
        panic!("expected AND before BETWEEN");
    };
    assert!(matches!(
        *between_node,
        Expr::Between { negated: false, .. }
    ));
    // Verify `c = 1 + (2 * (-3))`.
    let Expr::Binary {
        op: BinaryOp::And,
        right: eq_node,
        ..
    } = *cmp_left
    else {
        panic!("expected AND before comparison");
    };
    match *eq_node {
        Expr::Binary {
            op: BinaryOp::Eq,
            right: rhs,
            ..
        } => match *rhs {
            Expr::Binary {
                op: BinaryOp::Add,
                left: one,
                right: mul,
            } => {
                assert_eq!(*one, Expr::Literal(Literal::Int(1)));
                assert!(matches!(
                    *mul,
                    Expr::Binary {
                        op: BinaryOp::Mul,
                        right: neg_three,
                        ..
                    } if matches!(*neg_three, Expr::Unary { op: UnaryOp::Neg, .. })
                ));
            }
            other => panic!("expected Add, got {other:?}"),
        },
        other => panic!("expected Eq, got {other:?}"),
    }
}

#[test]
fn transactions_and_explain() {
    let sql = "
        BEGIN;
        BEGIN SI;
        BEGIN SSI TRANSACTION;
        SAVEPOINT sp1;
        ROLLBACK TO SAVEPOINT sp1;
        ROLLBACK TO sp1;
        RELEASE SAVEPOINT sp1;
        RELEASE sp1;
        COMMIT;
        ROLLBACK;
        EXPLAIN SELECT 1;
    ";
    let stmts = parse_sql(sql).unwrap();
    assert_eq!(stmts.len(), 11);
    assert!(matches!(stmts[0], Statement::Begin(b) if b.mode == BeginMode::Default));
    assert!(matches!(stmts[1], Statement::Begin(b) if b.mode == BeginMode::Si));
    assert!(matches!(stmts[2], Statement::Begin(b) if b.mode == BeginMode::Ssi));
    assert!(matches!(&stmts[3], Statement::Savepoint(n) if n == "sp1"));
    assert!(
        matches!(&stmts[4], Statement::Rollback(r) if r.to_savepoint.as_deref() == Some("sp1"))
    );
    assert!(
        matches!(&stmts[5], Statement::Rollback(r) if r.to_savepoint.as_deref() == Some("sp1"))
    );
    assert!(matches!(&stmts[6], Statement::ReleaseSavepoint(n) if n == "sp1"));
    assert!(matches!(&stmts[7], Statement::ReleaseSavepoint(n) if n == "sp1"));
    assert!(matches!(stmts[8], Statement::Commit));
    assert!(matches!(&stmts[9], Statement::Rollback(r) if r.to_savepoint.is_none()));
    assert!(matches!(stmts[10], Statement::Explain(_)));
}

#[test]
fn syntax_and_lexer_error_spans() {
    let err = parse_one("SELECT\n  a,\n  FROM t;").unwrap_err();
    assert_eq!(err.span(), Some(Span::new(3, 3)));

    let err = parse_one("SELECT 'unterminated\nline2").unwrap_err();
    assert_eq!(err.span(), Some(Span::new(1, 8)));

    let err = parse_one("SELECT 1 /* unclosed").unwrap_err();
    assert_eq!(err.span(), Some(Span::new(1, 10)));

    let err = parse_one("SELECT X'ABC';").unwrap_err();
    assert_eq!(err.span(), Some(Span::new(1, 8)));

    assert!(matches!(parse_one("   ;  "), Err(SqlError::Parse { .. })));
    assert!(matches!(
        parse_one("SELECT 1; SELECT 2;"),
        Err(SqlError::Parse { .. })
    ));
}

#[test]
fn schema_catalog_strict_types_defaults_and_views() {
    let mut catalog = SchemaCatalog::new();
    let Statement::CreateTable(ct) = parse_one(
        "CREATE TABLE items (
            id INT PRIMARY KEY,
            name TEXT NOT NULL,
            score FLOAT DEFAULT 1.5,
            active BOOL DEFAULT true,
            ip IP,
            vec VECTOR(2),
            meta JSONB
        ) STRICT;",
    )
    .unwrap() else {
        panic!("expected CreateTable");
    };
    catalog.create_table(&ct).unwrap();
    let tbl = catalog.get_table("ITEMS").unwrap();

    // Valid row via bind_insert_row with omitted default columns.
    let bound = tbl
        .bind_insert_row(
            &[
                "id".into(),
                "name".into(),
                "ip".into(),
                "vec".into(),
                "meta".into(),
            ],
            &[
                Value::Int(7),
                Value::Text("node".into()),
                Value::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                Value::Blob(vec![0u8; 8]),
                Value::Text("{\"ok\":true}".into()),
            ],
        )
        .unwrap();
    assert_eq!(bound[2], Value::Float(1.5));
    assert_eq!(bound[3], Value::Bool(true));
    assert!(catalog.validate_row("items", &bound).is_ok());

    // Strict mode rejects Int where Float is expected.
    let mut bad_type = bound.clone();
    bad_type[2] = Value::Int(3);
    assert!(matches!(
        catalog.validate_row("items", &bad_type),
        Err(SqlError::Type(_))
    ));

    // NOT NULL violation.
    let mut null_name = bound.clone();
    null_name[1] = Value::Null;
    assert!(matches!(
        catalog.validate_row("items", &null_name),
        Err(SqlError::Type(_))
    ));

    // VECTOR(2) rejects wrong byte length.
    let mut bad_vec = bound.clone();
    bad_vec[5] = Value::Blob(vec![0u8; 4]);
    assert!(matches!(
        catalog.validate_row("items", &bad_vec),
        Err(SqlError::Type(_))
    ));

    // Bad default literal fails schema creation.
    let Statement::CreateTable(bad_ct) =
        parse_one("CREATE TABLE bad (id INT NOT NULL DEFAULT NULL) STRICT;").unwrap()
    else {
        panic!("expected CreateTable");
    };
    assert!(matches!(
        catalog.create_table(&bad_ct),
        Err(SqlError::Type(_))
    ));

    // Bad IP default fails schema creation.
    let Statement::CreateTable(bad_ip) =
        parse_one("CREATE TABLE bad_ip (addr IP DEFAULT 'not-an-ip') STRICT;").unwrap()
    else {
        panic!("expected CreateTable");
    };
    assert!(matches!(
        catalog.create_table(&bad_ip),
        Err(SqlError::Type(_))
    ));

    // Bind DML statement catches unknown columns and mismatched literals.
    let bad_ins =
        parse_one("INSERT INTO items (id, name, score) VALUES (1, 'ok', 'wrong');").unwrap();
    assert!(matches!(
        catalog.bind_statement(&bad_ins),
        Err(SqlError::Type(_))
    ));
    let good_upd = parse_one("UPDATE items SET score = 9.5 WHERE id = 1;").unwrap();
    assert!(catalog.bind_statement(&good_upd).is_ok());

    // Live view registration and drop guard.
    let Statement::CreateView(lv) = parse_one(
        "CREATE LIVE VIEW item_counts AS SELECT name, COUNT(*) FROM items GROUP BY name;",
    )
    .unwrap() else {
        panic!("expected CreateView");
    };
    catalog.register_view(&lv).unwrap();
    assert!(catalog.get_view("item_counts").unwrap().live);
    assert!(catalog.drop_view("item_counts", false, false).is_err());
    assert!(catalog.drop_view("item_counts", true, false).is_ok());
}

#[test]
fn exists_not_predicates_derived_tables_and_scalar_subquery() {
    let sql = "
        SELECT sub.id, (SELECT MAX(score) FROM items i WHERE i.id = sub.id) AS top_score
        FROM (SELECT id, name FROM items WHERE name NOT LIKE 'tmp%' AND id NOT BETWEEN 10 AND 20) sub
        WHERE EXISTS (SELECT 1 FROM items x WHERE x.id = sub.id)
          AND NOT EXISTS (SELECT 1 FROM banned b WHERE b.id = sub.id)
          AND sub.name IS NOT NULL;
    ";
    let Statement::Query(q) = parse_one(sql).unwrap() else {
        panic!("expected Query");
    };
    let SetExpr::Select(sel) = q.body else {
        panic!("expected Select");
    };
    assert!(matches!(
        &sel.projection[1],
        SelectItem::Expr {
            expr: Expr::Subquery(_),
            alias: Some(a)
        } if a == "top_score"
    ));
    assert!(matches!(
        &sel.from[0].relation,
        TableFactor::Derived { alias: Some(a), .. } if a == "sub"
    ));
    // Verify outer WHERE has EXISTS, NOT EXISTS, and IS NOT NULL.
    let where_expr = sel.where_clause.unwrap();
    let Expr::Binary {
        op: BinaryOp::And,
        left,
        right,
    } = where_expr
    else {
        panic!("expected AND");
    };
    assert!(matches!(*right, Expr::IsNull { negated: true, .. }));
    let Expr::Binary {
        op: BinaryOp::And,
        left: exists_l,
        right: not_exists_r,
    } = *left
    else {
        panic!("expected AND");
    };
    assert!(matches!(*exists_l, Expr::Exists { negated: false, .. }));
    assert!(matches!(*not_exists_r, Expr::Exists { negated: true, .. }));
}

#[test]
fn parse_generated_columns_stored_virtual_and_default() {
    let sql = "
        CREATE TABLE orders (
            id INT PRIMARY KEY,
            qty INT NOT NULL,
            unit_price INT NOT NULL,
            subtotal INT GENERATED ALWAYS AS (qty * unit_price) STORED,
            double_sub INT GENERATED ALWAYS AS (subtotal * 2) VIRTUAL,
            implicit_virt INT GENERATED ALWAYS AS (qty + 1)
        ) STRICT;
    ";
    let Statement::CreateTable(ct) = parse_one(sql).unwrap() else {
        panic!("expected CreateTable");
    };
    assert!(ct.columns[0].generated.is_none());
    assert!(ct.columns[3].generated.as_ref().unwrap().stored);
    assert!(!ct.columns[4].generated.as_ref().unwrap().stored);
    assert!(!ct.columns[5].generated.as_ref().unwrap().stored);

    // Schema catalog rejects DEFAULT + GENERATED on same column.
    let bad = "CREATE TABLE bad (id INT PRIMARY KEY, x INT DEFAULT 1 GENERATED ALWAYS AS (id + 1) STORED);";
    let Statement::CreateTable(bad_ct) = parse_one(bad).unwrap() else {
        panic!("expected CreateTable");
    };
    let mut catalog = SchemaCatalog::new();
    assert!(catalog.create_table(&bad_ct).is_err());

    // Valid schema omits generated columns on positional INSERT and rejects explicit target.
    catalog.create_table(&ct).unwrap();
    let schema = catalog.get_table("orders").unwrap();
    let row = schema
        .bind_insert_row(&[], &[Value::Int(1), Value::Int(3), Value::Int(10)])
        .unwrap();
    assert_eq!(&row[..3], &[Value::Int(1), Value::Int(3), Value::Int(10)]);
    assert!(schema
        .bind_insert_row(
            &[
                "id".into(),
                "qty".into(),
                "unit_price".into(),
                "subtotal".into()
            ],
            &[Value::Int(1), Value::Int(3), Value::Int(10), Value::Int(99)],
        )
        .is_err());
}

#[test]
fn parse_triggers_when_new_old_and_drop_trigger() {
    let sql = "
        CREATE TRIGGER IF NOT EXISTS trg_drop_warn
        BEFORE UPDATE ON balances
        FOR EACH ROW
        WHEN NEW.val < OLD.val
        BEGIN
            INSERT INTO warnings VALUES (NEW.id, OLD.val, NEW.val);
            UPDATE counters SET drops = drops + 1 WHERE id = 1;
        END;
        DROP TRIGGER IF EXISTS trg_drop_warn;
    ";
    let stmts = parse_sql(sql).unwrap();
    assert_eq!(stmts.len(), 2);
    let Statement::CreateTrigger(ct) = &stmts[0] else {
        panic!("expected CreateTrigger");
    };
    assert!(ct.if_not_exists);
    assert_eq!(ct.name, "trg_drop_warn");
    assert_eq!(ct.timing, TriggerTiming::Before);
    assert_eq!(ct.event, TriggerEvent::Update);
    assert_eq!(ct.table, "balances");
    assert!(ct.for_each_row);
    assert!(ct.when.is_some());
    assert_eq!(ct.body.len(), 2);
    assert!(matches!(
        &stmts[1],
        Statement::DropTrigger(d) if d.if_exists && d.name == "trg_drop_warn"
    ));
}

#[test]
fn parse_create_virtual_table_rtree_2d_and_3d() {
    let stmts = parse_sql(
        "CREATE VIRTUAL TABLE IF NOT EXISTS boxes2d USING rtree(id, min_x, max_x, min_y, max_y);
         CREATE VIRTUAL TABLE boxes3d USING rtree(id, min_x, max_x, min_y, max_y, min_z, max_z);",
    )
    .unwrap();
    assert_eq!(stmts.len(), 2);
    let Statement::CreateVirtualTable(vt2) = &stmts[0] else {
        panic!("expected CreateVirtualTable");
    };
    assert!(vt2.if_not_exists);
    assert_eq!(vt2.name, "boxes2d");
    assert_eq!(vt2.module, "rtree");
    assert_eq!(vt2.args, vec!["id", "min_x", "max_x", "min_y", "max_y"]);
    let Statement::CreateVirtualTable(vt3) = &stmts[1] else {
        panic!("expected CreateVirtualTable");
    };
    assert_eq!(vt3.args.len(), 7);
}

#[test]
fn parse_jsonb_operators_precedence_and_multimodal_queries() {
    // 1. Lexer emits Arrow, DoubleArrow, AtGt cleanly while preserving Minus and rejecting bare '@'.
    let toks = tokenize("doc -> 'a' ->> 'b' @> '{\"k\":1}' - 2").unwrap();
    assert!(toks.iter().any(|t| t.kind == TokenKind::Arrow));
    assert!(toks.iter().any(|t| t.kind == TokenKind::DoubleArrow));
    assert!(toks.iter().any(|t| t.kind == TokenKind::AtGt));
    assert!(toks.iter().any(|t| t.kind == TokenKind::Minus));
    assert!(tokenize("SELECT doc @ 'a'").is_err());

    // 2. Chained `doc -> 'a' ->> 'b' = 'x'` is left-associative and binds tighter than `=`.
    let Statement::Query(q) = parse_one(
        "SELECT id FROM docs WHERE doc -> 'a' ->> 'b' = 'x' AND doc @> '{\"active\":true}' AND id > 10;",
    )
    .unwrap() else {
        panic!("expected Query");
    };
    let dinkydb_sql::SetExpr::Select(sel) = q.body else {
        panic!("expected Select");
    };
    let where_expr = sel.where_clause.expect("expected WHERE clause");
    let Expr::Binary {
        op: BinaryOp::And,
        left: left_and,
        right: id_gt,
    } = where_expr
    else {
        panic!("expected outer AND");
    };
    assert!(matches!(
        *id_gt,
        Expr::Binary {
            op: BinaryOp::Gt,
            ..
        }
    ));

    let Expr::Binary {
        op: BinaryOp::And,
        left: eq_expr,
        right: contains_expr,
    } = *left_and
    else {
        panic!("expected inner AND");
    };
    assert!(matches!(
        *contains_expr,
        Expr::Binary {
            op: BinaryOp::JsonContains,
            ..
        }
    ));

    let Expr::Binary {
        op: BinaryOp::Eq,
        left: chain,
        right: rhs_x,
    } = *eq_expr
    else {
        panic!("expected Eq");
    };
    assert_eq!(*rhs_x, Expr::Literal(Literal::Text("x".into())));

    let Expr::Binary {
        op: BinaryOp::JsonGetText,
        left: arrow_node,
        right: key_b,
    } = *chain
    else {
        panic!("expected outer JsonGetText (->>)");
    };
    assert_eq!(*key_b, Expr::Literal(Literal::Text("b".into())));
    assert!(matches!(
        *arrow_node,
        Expr::Binary {
            op: BinaryOp::JsonGet,
            ..
        }
    ));

    // 3. Hybrid vector + BM25 + JSONB query parses cleanly.
    let hybrid_sql = "
        SELECT id,
               doc -> 'tags' ->> 0 AS primary_tag,
               0.6 * vec_cosine(emb, '[1.0, 0.0, 0.0]') + 0.4 * bm25_match(body, 'dns cache') AS score
        FROM articles
        WHERE meta @> '{\"published\":true}' AND bm25_match(body, 'dns cache') > 0
        ORDER BY score DESC
        LIMIT 5;
    ";
    let Statement::Query(hq) = parse_one(hybrid_sql).unwrap() else {
        panic!("expected Query");
    };
    assert_eq!(hq.order_by.len(), 1);
    assert!(hq.limit.is_some());
}
