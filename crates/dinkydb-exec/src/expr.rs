//! SQL expression evaluator (scalar + vectorized 1024-row batch), constant folding,
//! parameter binding, 3-valued logic, and `O(n*m)` SQL `LIKE` matching.

use std::cmp::Ordering;
use std::net::IpAddr;

use dinkydb_core::{
    cmp_decimal, decimal_add, decimal_digit_count, decimal_div, decimal_mul, decimal_rem,
    decimal_sub, decimal_to_f64, format_decimal, parse_decimal_str, rescale_decimal, Value,
};
use dinkydb_ivm::OrderedValue;
use dinkydb_sql::{
    Assignment, BinaryOp, ColumnRef, DataType, DeleteStmt, Expr, FunctionArg, InsertSource,
    InsertStmt, Literal, OrderByExpr, ParamRef, Query, SelectItem, SelectStmt, SetExpr, Statement,
    UnaryOp, UpdateStmt, WindowFrame, WindowFrameBound, WindowSpec,
};

use crate::batch::{RowSchema, VectorBatch};
use crate::collation::{compare_builtin_collation, CollationRegistry};
use crate::error::ExecError;
use crate::multimodal::{
    eval_bm25_match, eval_crc32, eval_date_add_sub, eval_date_format, eval_date_part,
    eval_datediff, eval_from_unixtime, eval_json_contains, eval_json_extract, eval_json_get,
    eval_json_get_text, eval_json_unquote, eval_json_valid, eval_md5, eval_timestampadd,
    eval_timestampdiff, eval_unix_timestamp, eval_vec_cosine, eval_vec_dims,
    eval_vec_distance_cosine, eval_vec_dot, eval_vec_from_text, eval_vec_l2, eval_vec_l2_sq,
    format_unix_utc, unix_secs_now,
};

/// Optional callback allowing expression evaluation to execute scalar/`IN`/`EXISTS` subqueries.
pub type SubqueryEval<'a> = &'a dyn Fn(&Query) -> Result<Vec<Vec<Value>>, ExecError>;

/// Converts anonymous positional parameters (`?`) into deterministic 1-based [`ParamRef::Indexed`]
/// slots so multi-row evaluation binds each placeholder consistently across every row.
pub fn bind_statement_params(stmt: &mut Statement) {
    let mut next_idx = 1usize;
    bind_stmt_rec(stmt, &mut next_idx);
}

fn bind_stmt_rec(stmt: &mut Statement, next: &mut usize) {
    match stmt {
        Statement::Insert(InsertStmt {
            source,
            on_conflict,
            returning,
            ..
        }) => {
            match source {
                InsertSource::Values(rows) => {
                    for row in rows {
                        for e in row {
                            bind_expr_params(e, next);
                        }
                    }
                }
                InsertSource::Query(q) => bind_query_params(q, next),
            }
            if let Some(oc) = on_conflict {
                if let dinkydb_sql::ConflictAction::DoUpdate {
                    assignments,
                    where_clause,
                } = &mut oc.action
                {
                    for a in assignments {
                        bind_expr_params(&mut a.value, next);
                    }
                    if let Some(w) = where_clause {
                        bind_expr_params(w, next);
                    }
                }
            }
            for item in returning {
                bind_select_item_params(item, next);
            }
        }
        Statement::Update(UpdateStmt {
            joins,
            assignments,
            where_clause,
            returning,
            ..
        }) => {
            for j in joins {
                if let Some(on) = &mut j.on {
                    bind_expr_params(on, next);
                }
            }
            for Assignment { value, .. } in assignments {
                bind_expr_params(value, next);
            }
            if let Some(w) = where_clause {
                bind_expr_params(w, next);
            }
            for item in returning {
                bind_select_item_params(item, next);
            }
        }
        Statement::Delete(DeleteStmt {
            where_clause,
            order_by,
            limit,
            returning,
            ..
        }) => {
            if let Some(w) = where_clause {
                bind_expr_params(w, next);
            }
            for ob in order_by {
                bind_expr_params(&mut ob.expr, next);
            }
            if let Some(l) = limit {
                bind_expr_params(l, next);
            }
            for item in returning {
                bind_select_item_params(item, next);
            }
        }
        Statement::Query(q) => bind_query_params(q, next),
        Statement::Explain(inner) => bind_stmt_rec(inner, next),
        Statement::CreateView(cv) => bind_query_params(&mut cv.query, next),
        Statement::AlterDatabase(ad) => bind_expr_params(&mut ad.value, next),
        Statement::Vacuum { into: Some(e) } => bind_expr_params(e, next),
        _ => {}
    }
}

fn bind_query_params(q: &mut Query, next: &mut usize) {
    if let Some(with) = &mut q.with {
        for cte in &mut with.ctes {
            bind_query_params(&mut cte.query, next);
        }
    }
    bind_set_expr_params(&mut q.body, next);
    for ob in &mut q.order_by {
        bind_expr_params(&mut ob.expr, next);
    }
    if let Some(l) = &mut q.limit {
        bind_expr_params(l, next);
    }
    if let Some(o) = &mut q.offset {
        bind_expr_params(o, next);
    }
}

fn bind_set_expr_params(se: &mut SetExpr, next: &mut usize) {
    match se {
        SetExpr::Select(sel) => bind_select_params(sel, next),
        SetExpr::SetOperation { left, right, .. } => {
            bind_set_expr_params(left, next);
            bind_set_expr_params(right, next);
        }
        SetExpr::Query(q) => bind_query_params(q, next),
    }
}

fn bind_select_params(sel: &mut SelectStmt, next: &mut usize) {
    for item in &mut sel.projection {
        bind_select_item_params(item, next);
    }
    for twj in &mut sel.from {
        if let dinkydb_sql::TableFactor::Derived { query, .. } = &mut twj.relation {
            bind_query_params(query, next);
        }
        for j in &mut twj.joins {
            if let dinkydb_sql::TableFactor::Derived { query, .. } = &mut j.relation {
                bind_query_params(query, next);
            }
            if let Some(on) = &mut j.on {
                bind_expr_params(on, next);
            }
        }
    }
    if let Some(w) = &mut sel.where_clause {
        bind_expr_params(w, next);
    }
    for g in &mut sel.group_by {
        bind_expr_params(g, next);
    }
    if let Some(h) = &mut sel.having {
        bind_expr_params(h, next);
    }
}

fn bind_select_item_params(item: &mut SelectItem, next: &mut usize) {
    if let SelectItem::Expr { expr, .. } = item {
        bind_expr_params(expr, next);
    }
}

fn bind_expr_params(expr: &mut Expr, next: &mut usize) {
    match expr {
        Expr::Param(p @ ParamRef::Positional) => {
            *p = ParamRef::Indexed(*next);
            *next += 1;
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => {
            bind_expr_params(expr, next);
        }
        Expr::Binary { left, right, .. } => {
            bind_expr_params(left, next);
            bind_expr_params(right, next);
        }
        Expr::InList { expr, list, .. } => {
            bind_expr_params(expr, next);
            for item in list {
                bind_expr_params(item, next);
            }
        }
        Expr::InSubquery { expr, subquery, .. } => {
            bind_expr_params(expr, next);
            bind_query_params(subquery, next);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            bind_expr_params(expr, next);
            bind_expr_params(low, next);
            bind_expr_params(high, next);
        }
        Expr::Like { expr, pattern, .. } => {
            bind_expr_params(expr, next);
            bind_expr_params(pattern, next);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                bind_expr_params(op, next);
            }
            for (w, t) in when_clauses {
                bind_expr_params(w, next);
                bind_expr_params(t, next);
            }
            if let Some(el) = else_clause {
                bind_expr_params(el, next);
            }
        }
        Expr::FunctionCall { args, over, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    bind_expr_params(e, next);
                }
            }
            if let Some(WindowSpec {
                partition_by,
                order_by,
                frame,
            }) = over
            {
                for p in partition_by {
                    bind_expr_params(p, next);
                }
                for OrderByExpr { expr, .. } in order_by {
                    bind_expr_params(expr, next);
                }
                if let Some(f) = frame {
                    if let WindowFrameBound::Preceding(e) | WindowFrameBound::Following(e) =
                        &mut f.start
                    {
                        bind_expr_params(e, next);
                    }
                    if let Some(WindowFrameBound::Preceding(e) | WindowFrameBound::Following(e)) =
                        &mut f.end
                    {
                        bind_expr_params(e, next);
                    }
                }
            }
        }
        Expr::Exists { subquery, .. } | Expr::Subquery(subquery) => {
            bind_query_params(subquery, next);
        }
        Expr::Literal(_) | Expr::Column(_) | Expr::Param(ParamRef::Indexed(_)) => {}
    }
}

/// Folds constant sub-expressions and simplifies boolean tautologies/identities.
pub fn fold_constants(expr: &Expr) -> Expr {
    match expr {
        Expr::Nested(inner) => fold_constants(inner),
        Expr::Unary { op, expr } => {
            let inner = fold_constants(expr);
            if let Expr::Literal(lit) = &inner {
                if let Ok(val) = eval_unary(*op, &lit.to_value()) {
                    if let Some(folded) = value_to_literal(&val) {
                        return Expr::Literal(folded);
                    }
                }
            }
            // Double negation simplification: NOT (NOT x) -> x (only when inner is boolean)
            Expr::Unary {
                op: *op,
                expr: Box::new(inner),
            }
        }
        Expr::Binary { left, op, right } => {
            let l = fold_constants(left);
            let r = fold_constants(right);
            if let (Expr::Literal(ll), Expr::Literal(rl)) = (&l, &r) {
                if let Ok(val) = eval_binary(*op, &ll.to_value(), &rl.to_value()) {
                    if let Some(folded) = value_to_literal(&val) {
                        return Expr::Literal(folded);
                    }
                }
            }
            match (*op, &l, &r) {
                (BinaryOp::And, Expr::Literal(Literal::Bool(true)), _) => return r,
                (BinaryOp::And, _, Expr::Literal(Literal::Bool(true))) => return l,
                (BinaryOp::And, Expr::Literal(Literal::Bool(false)), _)
                | (BinaryOp::And, _, Expr::Literal(Literal::Bool(false))) => {
                    return Expr::Literal(Literal::Bool(false));
                }
                (BinaryOp::Or, Expr::Literal(Literal::Bool(false)), _) => return r,
                (BinaryOp::Or, _, Expr::Literal(Literal::Bool(false))) => return l,
                (BinaryOp::Or, Expr::Literal(Literal::Bool(true)), _)
                | (BinaryOp::Or, _, Expr::Literal(Literal::Bool(true))) => {
                    return Expr::Literal(Literal::Bool(true));
                }
                _ => {}
            }
            Expr::Binary {
                left: Box::new(l),
                op: *op,
                right: Box::new(r),
            }
        }
        Expr::IsNull { expr, negated } => {
            let inner = fold_constants(expr);
            if let Expr::Literal(lit) = &inner {
                let is_null = matches!(lit, Literal::Null);
                return Expr::Literal(Literal::Bool(if *negated { !is_null } else { is_null }));
            }
            Expr::IsNull {
                expr: Box::new(inner),
                negated: *negated,
            }
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => Expr::Between {
            expr: Box::new(fold_constants(expr)),
            low: Box::new(fold_constants(low)),
            high: Box::new(fold_constants(high)),
            negated: *negated,
        },
        Expr::InList {
            expr,
            list,
            negated,
        } => Expr::InList {
            expr: Box::new(fold_constants(expr)),
            list: list.iter().map(fold_constants).collect(),
            negated: *negated,
        },
        Expr::Like {
            expr,
            pattern,
            negated,
        } => {
            let e = fold_constants(expr);
            let p = fold_constants(pattern);
            if let (Expr::Literal(Literal::Text(s)), Expr::Literal(Literal::Text(pat))) = (&e, &p) {
                let matched = sql_like_match(s, pat);
                return Expr::Literal(Literal::Bool(if *negated { !matched } else { matched }));
            }
            Expr::Like {
                expr: Box::new(e),
                pattern: Box::new(p),
                negated: *negated,
            }
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => Expr::Case {
            operand: operand.as_ref().map(|e| Box::new(fold_constants(e))),
            when_clauses: when_clauses
                .iter()
                .map(|(w, t)| (fold_constants(w), fold_constants(t)))
                .collect(),
            else_clause: else_clause.as_ref().map(|e| Box::new(fold_constants(e))),
        },
        Expr::Cast { expr, data_type } => {
            let inner = fold_constants(expr);
            if let Expr::Literal(lit) = &inner {
                if let Ok(val) = eval_cast(&lit.to_value(), *data_type) {
                    if let Some(folded) = value_to_literal(&val) {
                        return Expr::Literal(folded);
                    }
                }
            }
            Expr::Cast {
                expr: Box::new(inner),
                data_type: *data_type,
            }
        }
        Expr::Collate { expr, collation } => Expr::Collate {
            expr: Box::new(fold_constants(expr)),
            collation: collation.clone(),
        },
        Expr::FunctionCall {
            name,
            distinct,
            args,
            over,
        } => Expr::FunctionCall {
            name: name.clone(),
            distinct: *distinct,
            args: args
                .iter()
                .map(|a| match a {
                    FunctionArg::Wildcard => FunctionArg::Wildcard,
                    FunctionArg::Expr(e) => FunctionArg::Expr(fold_constants(e)),
                })
                .collect(),
            over: over.as_ref().map(|w| WindowSpec {
                partition_by: w.partition_by.iter().map(fold_constants).collect(),
                order_by: w
                    .order_by
                    .iter()
                    .map(|ob| OrderByExpr {
                        expr: fold_constants(&ob.expr),
                        collation: ob.collation.clone(),
                        order: ob.order,
                        nulls: ob.nulls,
                    })
                    .collect(),
                frame: w.frame.as_ref().map(|f| WindowFrame {
                    units: f.units,
                    start: match &f.start {
                        WindowFrameBound::Preceding(e) => {
                            WindowFrameBound::Preceding(Box::new(fold_constants(e)))
                        }
                        WindowFrameBound::Following(e) => {
                            WindowFrameBound::Following(Box::new(fold_constants(e)))
                        }
                        other => other.clone(),
                    },
                    end: f.end.as_ref().map(|end_b| match end_b {
                        WindowFrameBound::Preceding(e) => {
                            WindowFrameBound::Preceding(Box::new(fold_constants(e)))
                        }
                        WindowFrameBound::Following(e) => {
                            WindowFrameBound::Following(Box::new(fold_constants(e)))
                        }
                        other => other.clone(),
                    }),
                }),
            }),
        },
        other => other.clone(),
    }
}

pub fn value_to_literal(val: &Value) -> Option<Literal> {
    match val {
        Value::Null => Some(Literal::Null),
        Value::Bool(b) => Some(Literal::Bool(*b)),
        Value::Int(i) => Some(Literal::Int(*i)),
        Value::Float(f) => Some(Literal::Float(*f)),
        Value::Text(s) => Some(Literal::Text(s.clone())),
        Value::Blob(b) => Some(Literal::Blob(b.clone())),
        Value::Decimal(_, _) | Value::Timestamp(_) | Value::Uuid(_) | Value::Ip(_) => None,
    }
}

/// Resolves the effective collation name for `expr` (explicit `COLLATE` overrides column default).
pub fn infer_expr_collation<'a>(expr: &'a Expr, schema: &'a RowSchema) -> Option<&'a str> {
    match expr {
        Expr::Nested(inner) => infer_expr_collation(inner, schema),
        Expr::Collate { collation, .. } => Some(collation.as_str()),
        Expr::Column(ColumnRef { table, column }) => schema
            .resolve(table.as_deref(), column)
            .ok()
            .and_then(|i| schema.collation_at(i)),
        _ => None,
    }
}

/// Validates a collation name against `registry` (if provided) or built-in collations.
fn validate_collation_opt(
    collation_name: &str,
    registry: Option<&CollationRegistry>,
) -> Result<(), ExecError> {
    if let Some(reg) = registry {
        return reg.validate(collation_name);
    }
    let upper = collation_name.trim().to_ascii_uppercase();
    if matches!(upper.as_str(), "BINARY" | "NOCASE" | "RTRIM" | "UNICODE") {
        Ok(())
    } else {
        Err(ExecError::Unsupported(format!(
            "collation '{collation_name}' requires --features locale-icu or register_collation()"
        )))
    }
}

/// Evaluates `expr` against a single row (zero batch allocation — used by OLTP fast path & DML).
pub fn eval_expr_row(
    expr: &Expr,
    schema: &RowSchema,
    row: &[Value],
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
) -> Result<Value, ExecError> {
    eval_expr_row_collated(expr, schema, row, params, subquery_eval, None)
}

/// Evaluates `expr` against a single row using `collations` for `COLLATE` and column collations.
pub fn eval_expr_row_collated(
    expr: &Expr,
    schema: &RowSchema,
    row: &[Value],
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
    collations: Option<&CollationRegistry>,
) -> Result<Value, ExecError> {
    match expr {
        Expr::Literal(lit) => Ok(lit.to_value()),
        Expr::Column(ColumnRef { table, column }) => {
            let idx = schema.resolve(table.as_deref(), column)?;
            Ok(row.get(idx).cloned().unwrap_or(Value::Null))
        }
        Expr::Param(ParamRef::Indexed(idx)) => {
            if *idx == 0 {
                return Err(ExecError::ParameterMissing(0));
            }
            params
                .get(*idx - 1)
                .cloned()
                .ok_or(ExecError::ParameterMissing(*idx))
        }
        Expr::Param(ParamRef::Positional) => params
            .first()
            .cloned()
            .ok_or(ExecError::ParameterMissing(1)),
        Expr::Nested(inner) => {
            eval_expr_row_collated(inner, schema, row, params, subquery_eval, collations)
        }
        Expr::Collate { expr, collation } => {
            validate_collation_opt(collation, collations)?;
            eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)
        }
        Expr::Unary { op, expr } => {
            let v = eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)?;
            eval_unary(*op, &v)
        }
        Expr::Binary { left, op, right } => {
            // Short-circuit 3-valued boolean operators where valid, still preserving NULL semantics.
            match op {
                BinaryOp::And => {
                    let lv = eval_expr_row_collated(
                        left,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    if matches!(lv, Value::Bool(false)) {
                        return Ok(Value::Bool(false));
                    }
                    let rv = eval_expr_row_collated(
                        right,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    eval_binary(BinaryOp::And, &lv, &rv)
                }
                BinaryOp::Or => {
                    let lv = eval_expr_row_collated(
                        left,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    if matches!(lv, Value::Bool(true)) {
                        return Ok(Value::Bool(true));
                    }
                    let rv = eval_expr_row_collated(
                        right,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    eval_binary(BinaryOp::Or, &lv, &rv)
                }
                BinaryOp::Eq
                | BinaryOp::NotEq
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq => {
                    let lv = eval_expr_row_collated(
                        left,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    let rv = eval_expr_row_collated(
                        right,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    let coll = infer_expr_collation(left, schema)
                        .or_else(|| infer_expr_collation(right, schema));
                    eval_binary_collated(*op, &lv, &rv, coll, collations)
                }
                _ => {
                    let lv = eval_expr_row_collated(
                        left,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    let rv = eval_expr_row_collated(
                        right,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    eval_binary(*op, &lv, &rv)
                }
            }
        }
        Expr::IsNull { expr, negated } => {
            let v = eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)?;
            let is_null = matches!(v, Value::Null);
            Ok(Value::Bool(if *negated { !is_null } else { is_null }))
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let v = eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)?;
            let lo = eval_expr_row_collated(low, schema, row, params, subquery_eval, collations)?;
            let hi = eval_expr_row_collated(high, schema, row, params, subquery_eval, collations)?;
            let coll = infer_expr_collation(expr, schema)
                .or_else(|| infer_expr_collation(low, schema))
                .or_else(|| infer_expr_collation(high, schema));
            let ge = eval_binary_collated(BinaryOp::GtEq, &v, &lo, coll, collations)?;
            let le = eval_binary_collated(BinaryOp::LtEq, &v, &hi, coll, collations)?;
            let between = eval_binary(BinaryOp::And, &ge, &le)?;
            if *negated {
                eval_unary(UnaryOp::Not, &between)
            } else {
                Ok(between)
            }
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let lhs = eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)?;
            if matches!(lhs, Value::Null) {
                return Ok(Value::Null);
            }
            let lhs_coll = infer_expr_collation(expr, schema);
            let mut saw_null = false;
            for item in list {
                let rhs =
                    eval_expr_row_collated(item, schema, row, params, subquery_eval, collations)?;
                if matches!(rhs, Value::Null) {
                    saw_null = true;
                    continue;
                }
                let coll = lhs_coll.or_else(|| infer_expr_collation(item, schema));
                if let Value::Bool(true) =
                    eval_binary_collated(BinaryOp::Eq, &lhs, &rhs, coll, collations)?
                {
                    return Ok(Value::Bool(!negated));
                }
            }
            if saw_null {
                Ok(Value::Null)
            } else {
                Ok(Value::Bool(*negated))
            }
        }
        Expr::InSubquery {
            expr,
            subquery,
            negated,
        } => {
            let eval_sq = subquery_eval.ok_or_else(|| {
                ExecError::Unsupported("IN subquery is not supported in this context".into())
            })?;
            let lhs = eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)?;
            let rows = eval_sq(subquery)?;
            if rows.is_empty() {
                return Ok(Value::Bool(*negated));
            }
            if matches!(lhs, Value::Null) {
                return Ok(Value::Null);
            }
            let lhs_coll = infer_expr_collation(expr, schema);
            let mut saw_null = false;
            for sq_row in rows {
                let rhs = sq_row.into_iter().next().unwrap_or(Value::Null);
                if matches!(rhs, Value::Null) {
                    saw_null = true;
                    continue;
                }
                if let Value::Bool(true) =
                    eval_binary_collated(BinaryOp::Eq, &lhs, &rhs, lhs_coll, collations)?
                {
                    return Ok(Value::Bool(!negated));
                }
            }
            if saw_null {
                Ok(Value::Null)
            } else {
                Ok(Value::Bool(*negated))
            }
        }
        Expr::Exists { subquery, negated } => {
            let eval_sq = subquery_eval.ok_or_else(|| {
                ExecError::Unsupported("EXISTS subquery is not supported in this context".into())
            })?;
            let rows = eval_sq(subquery)?;
            let exists = !rows.is_empty();
            Ok(Value::Bool(if *negated { !exists } else { exists }))
        }
        Expr::Subquery(subquery) => {
            let eval_sq = subquery_eval.ok_or_else(|| {
                ExecError::Unsupported("scalar subquery is not supported in this context".into())
            })?;
            let rows = eval_sq(subquery)?;
            if rows.len() > 1 {
                return Err(ExecError::Runtime(
                    "scalar subquery returned more than one row".into(),
                ));
            }
            Ok(rows
                .into_iter()
                .next()
                .and_then(|r| r.into_iter().next())
                .unwrap_or(Value::Null))
        }
        Expr::Like {
            expr,
            pattern,
            negated,
        } => {
            let val = eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)?;
            let pat =
                eval_expr_row_collated(pattern, schema, row, params, subquery_eval, collations)?;
            match (val, pat) {
                (Value::Null, _) | (_, Value::Null) => Ok(Value::Null),
                (Value::Text(s), Value::Text(p)) => {
                    let matched = sql_like_match(&s, &p);
                    Ok(Value::Bool(if *negated { !matched } else { matched }))
                }
                (v, p) => Err(ExecError::TypeError(format!(
                    "LIKE requires TEXT operands, got {} and {}",
                    value_type_name(&v),
                    value_type_name(&p)
                ))),
            }
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op_expr) = operand {
                let target = eval_expr_row_collated(
                    op_expr,
                    schema,
                    row,
                    params,
                    subquery_eval,
                    collations,
                )?;
                let op_coll = infer_expr_collation(op_expr, schema);
                for (when_e, then_e) in when_clauses {
                    let candidate = eval_expr_row_collated(
                        when_e,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    let coll = op_coll.or_else(|| infer_expr_collation(when_e, schema));
                    if matches!(
                        eval_binary_collated(BinaryOp::Eq, &target, &candidate, coll, collations)?,
                        Value::Bool(true)
                    ) {
                        return eval_expr_row_collated(
                            then_e,
                            schema,
                            row,
                            params,
                            subquery_eval,
                            collations,
                        );
                    }
                }
            } else {
                for (when_e, then_e) in when_clauses {
                    let cond = eval_expr_row_collated(
                        when_e,
                        schema,
                        row,
                        params,
                        subquery_eval,
                        collations,
                    )?;
                    if is_truthy(&cond) {
                        return eval_expr_row_collated(
                            then_e,
                            schema,
                            row,
                            params,
                            subquery_eval,
                            collations,
                        );
                    }
                }
            }
            match else_clause {
                Some(el) => {
                    eval_expr_row_collated(el, schema, row, params, subquery_eval, collations)
                }
                None => Ok(Value::Null),
            }
        }
        Expr::Cast { expr, data_type } => {
            let v = eval_expr_row_collated(expr, schema, row, params, subquery_eval, collations)?;
            eval_cast(&v, *data_type)
        }
        Expr::FunctionCall {
            name, args, over, ..
        } => {
            if over.is_some() {
                return Err(ExecError::Runtime(format!(
                    "window function '{name}' must be evaluated by the Window operator"
                )));
            }
            eval_scalar_function(name, args, schema, row, params, subquery_eval)
        }
    }
}

/// Evaluates an expression over a columnar 1024-row [`VectorBatch`], producing one value per row.
pub fn eval_expr_batch(
    expr: &Expr,
    schema: &RowSchema,
    batch: &VectorBatch,
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
) -> Result<Vec<Value>, ExecError> {
    eval_expr_batch_collated(expr, schema, batch, params, subquery_eval, None)
}

#[inline]
fn try_eval_const_scalar(expr: &Expr, params: &[Value]) -> Result<Option<Value>, ExecError> {
    match expr {
        Expr::Literal(lit) => Ok(Some(lit.to_value())),
        Expr::Param(ParamRef::Indexed(idx)) => {
            if *idx == 0 {
                return Err(ExecError::ParameterMissing(0));
            }
            let val = params
                .get(*idx - 1)
                .cloned()
                .ok_or(ExecError::ParameterMissing(*idx))?;
            Ok(Some(val))
        }
        Expr::Nested(inner) => try_eval_const_scalar(inner, params),
        _ => Ok(None),
    }
}

/// Returns `true` when `expr` is side-effect-free and cannot error on division/overflow/subquery,
/// making eager columnar `AND`/`OR` evaluation 100% equivalent to short-circuit row evaluation.
fn is_safe_eager_batch_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Literal(_) | Expr::Column(_) | Expr::Param(_) => true,
        Expr::Nested(inner) | Expr::IsNull { expr: inner, .. } => is_safe_eager_batch_expr(inner),
        Expr::Like { expr, pattern, .. } => {
            is_safe_eager_batch_expr(expr) && is_safe_eager_batch_expr(pattern)
        }
        Expr::Binary { left, op, right } => {
            matches!(
                op,
                BinaryOp::Eq
                    | BinaryOp::NotEq
                    | BinaryOp::Lt
                    | BinaryOp::LtEq
                    | BinaryOp::Gt
                    | BinaryOp::GtEq
                    | BinaryOp::And
                    | BinaryOp::Or
            ) && is_safe_eager_batch_expr(left)
                && is_safe_eager_batch_expr(right)
        }
        _ => false,
    }
}

/// Evaluates an expression over a [`VectorBatch`] using `collations` for `COLLATE` and column defaults.
pub fn eval_expr_batch_collated(
    expr: &Expr,
    schema: &RowSchema,
    batch: &VectorBatch,
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
    collations: Option<&CollationRegistry>,
) -> Result<Vec<Value>, ExecError> {
    // Fast zero-overhead paths for direct column references and literals.
    match expr {
        Expr::Literal(lit) => return Ok(vec![lit.to_value(); batch.row_count]),
        Expr::Column(ColumnRef { table, column }) => {
            let idx = schema.resolve(table.as_deref(), column)?;
            return Ok(batch.columns[idx].clone());
        }
        Expr::Param(ParamRef::Indexed(idx)) => {
            if *idx == 0 {
                return Err(ExecError::ParameterMissing(0));
            }
            let val = params
                .get(*idx - 1)
                .cloned()
                .ok_or(ExecError::ParameterMissing(*idx))?;
            return Ok(vec![val; batch.row_count]);
        }
        Expr::Nested(inner) => {
            return eval_expr_batch_collated(
                inner,
                schema,
                batch,
                params,
                subquery_eval,
                collations,
            );
        }
        Expr::IsNull {
            expr: inner,
            negated,
        } => {
            if let Expr::Column(ColumnRef { table, column }) = inner.as_ref() {
                let idx = schema.resolve(table.as_deref(), column)?;
                let neg = *negated;
                return Ok(batch.columns[idx]
                    .iter()
                    .map(|v| Value::Bool(matches!(v, Value::Null) ^ neg))
                    .collect());
            }
        }
        Expr::Binary { left, op, right } => {
            match op {
                BinaryOp::Eq
                | BinaryOp::NotEq
                | BinaryOp::Lt
                | BinaryOp::LtEq
                | BinaryOp::Gt
                | BinaryOp::GtEq => {
                    // Columnar fast path: hoist collation & literal/param outside the 1024-row loop
                    // without cloning all columns of every row into `scratch_row`.
                    let coll = infer_expr_collation(left, schema)
                        .or_else(|| infer_expr_collation(right, schema));
                    if let (Expr::Column(ColumnRef { table, column }), Some(rhs)) =
                        (left.as_ref(), try_eval_const_scalar(right, params)?)
                    {
                        let idx = schema.resolve(table.as_deref(), column)?;
                        let col = &batch.columns[idx];
                        let mut out = Vec::with_capacity(batch.row_count);
                        for v in col {
                            out.push(eval_binary_collated(*op, v, &rhs, coll, collations)?);
                        }
                        return Ok(out);
                    }
                    if let (Some(lhs), Expr::Column(ColumnRef { table, column })) =
                        (try_eval_const_scalar(left, params)?, right.as_ref())
                    {
                        let idx = schema.resolve(table.as_deref(), column)?;
                        let col = &batch.columns[idx];
                        let mut out = Vec::with_capacity(batch.row_count);
                        for v in col {
                            out.push(eval_binary_collated(*op, &lhs, v, coll, collations)?);
                        }
                        return Ok(out);
                    }
                    if let (
                        Expr::Column(ColumnRef {
                            table: lt,
                            column: lc,
                        }),
                        Expr::Column(ColumnRef {
                            table: rt,
                            column: rc,
                        }),
                    ) = (left.as_ref(), right.as_ref())
                    {
                        let lidx = schema.resolve(lt.as_deref(), lc)?;
                        let ridx = schema.resolve(rt.as_deref(), rc)?;
                        let mut out = Vec::with_capacity(batch.row_count);
                        for (lv, rv) in batch.columns[lidx].iter().zip(batch.columns[ridx].iter()) {
                            out.push(eval_binary_collated(*op, lv, rv, coll, collations)?);
                        }
                        return Ok(out);
                    }
                }
                BinaryOp::And | BinaryOp::Or
                    if subquery_eval.is_none() && is_safe_eager_batch_expr(right) =>
                {
                    let lvals =
                        eval_expr_batch_collated(left, schema, batch, params, None, collations)?;
                    let rvals =
                        eval_expr_batch_collated(right, schema, batch, params, None, collations)?;
                    let mut out = Vec::with_capacity(batch.row_count);
                    for (lv, rv) in lvals.iter().zip(rvals.iter()) {
                        out.push(eval_binary(*op, lv, rv)?);
                    }
                    return Ok(out);
                }
                _ => {}
            }
        }
        Expr::Like {
            expr: inner,
            pattern,
            negated,
        } => {
            if let (Expr::Column(ColumnRef { table, column }), Some(Value::Text(pat))) =
                (inner.as_ref(), try_eval_const_scalar(pattern, params)?)
            {
                let idx = schema.resolve(table.as_deref(), column)?;
                let mut out = Vec::with_capacity(batch.row_count);
                for v in &batch.columns[idx] {
                    match v {
                        Value::Null => out.push(Value::Null),
                        Value::Text(s) => {
                            let matched = sql_like_match(s, &pat);
                            out.push(Value::Bool(if *negated { !matched } else { matched }));
                        }
                        other => {
                            let s = value_to_string(other);
                            let matched = sql_like_match(&s, &pat);
                            out.push(Value::Bool(if *negated { !matched } else { matched }));
                        }
                    }
                }
                return Ok(out);
            }
        }
        _ => {}
    }

    let mut out = Vec::with_capacity(batch.row_count);
    let mut scratch_row = Vec::with_capacity(batch.columns.len());
    for r in 0..batch.row_count {
        scratch_row.clear();
        for col in &batch.columns {
            scratch_row.push(col[r].clone());
        }
        out.push(eval_expr_row_collated(
            expr,
            schema,
            &scratch_row,
            params,
            subquery_eval,
            collations,
        )?);
    }
    Ok(out)
}

/// Evaluates a predicate over a [`VectorBatch`], returning a boolean selection vector.
pub fn eval_predicate_batch(
    predicate: &Expr,
    schema: &RowSchema,
    batch: &VectorBatch,
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
) -> Result<Vec<bool>, ExecError> {
    eval_predicate_batch_collated(predicate, schema, batch, params, subquery_eval, None)
}

/// Evaluates a predicate over a [`VectorBatch`] using `collations`.
pub fn eval_predicate_batch_collated(
    predicate: &Expr,
    schema: &RowSchema,
    batch: &VectorBatch,
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
    collations: Option<&CollationRegistry>,
) -> Result<Vec<bool>, ExecError> {
    let vals =
        eval_expr_batch_collated(predicate, schema, batch, params, subquery_eval, collations)?;
    Ok(vals.iter().map(is_truthy).collect())
}

/// Evaluates a predicate on a single row (`Value::Bool(true)` => `true`, `false`/`NULL` => `false`).
#[inline]
pub fn eval_predicate_row(
    predicate: &Expr,
    schema: &RowSchema,
    row: &[Value],
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
) -> Result<bool, ExecError> {
    eval_predicate_row_collated(predicate, schema, row, params, subquery_eval, None)
}

/// Evaluates a predicate on a single row using `collations`.
#[inline]
pub fn eval_predicate_row_collated(
    predicate: &Expr,
    schema: &RowSchema,
    row: &[Value],
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
    collations: Option<&CollationRegistry>,
) -> Result<bool, ExecError> {
    let v = eval_expr_row_collated(predicate, schema, row, params, subquery_eval, collations)?;
    Ok(is_truthy(&v))
}

#[inline]
pub fn is_truthy(val: &Value) -> bool {
    match val {
        Value::Bool(b) => *b,
        Value::Int(i) => *i != 0,
        Value::Float(f) => *f != 0.0 && !f.is_nan(),
        _ => false,
    }
}

#[inline]
fn as_sql_bool(val: &Value) -> Option<Option<bool>> {
    match val {
        Value::Null => Some(None),
        Value::Bool(b) => Some(Some(*b)),
        Value::Int(i) => Some(Some(*i != 0)),
        Value::Float(f) => Some(Some(*f != 0.0 && !f.is_nan())),
        _ => None,
    }
}

/// Evaluates SQL unary operators (`-`, `+`, `NOT`).
pub fn eval_unary(op: UnaryOp, v: &Value) -> Result<Value, ExecError> {
    match op {
        UnaryOp::Not => match as_sql_bool(v) {
            Some(None) => Ok(Value::Null),
            Some(Some(b)) => Ok(Value::Bool(!b)),
            None => Err(ExecError::TypeError(format!(
                "NOT requires BOOL, got {}",
                value_type_name(v)
            ))),
        },
        UnaryOp::Neg => match v {
            Value::Null => Ok(Value::Null),
            Value::Int(i) => i
                .checked_neg()
                .map(Value::Int)
                .ok_or_else(|| ExecError::Runtime("integer negation overflow".into())),
            Value::Float(f) => Ok(Value::Float(-f)),
            Value::Decimal(m, s) => m
                .checked_neg()
                .map(|nm| Value::Decimal(nm, *s))
                .ok_or_else(|| ExecError::Runtime("DECIMAL negation overflow".into())),
            other => Err(ExecError::TypeError(format!(
                "unary '-' requires numeric value, got {}",
                value_type_name(other)
            ))),
        },
        UnaryOp::Pos => match v {
            Value::Null => Ok(Value::Null),
            Value::Int(_) | Value::Float(_) | Value::Decimal(_, _) => Ok(v.clone()),
            other => Err(ExecError::TypeError(format!(
                "unary '+' requires numeric value, got {}",
                value_type_name(other)
            ))),
        },
    }
}

/// Evaluates SQL binary operators with strict 3-valued NULL semantics.
pub fn eval_binary(op: BinaryOp, left: &Value, right: &Value) -> Result<Value, ExecError> {
    match op {
        BinaryOp::And => match (as_sql_bool(left), as_sql_bool(right)) {
            (Some(Some(false)), Some(_)) | (Some(_), Some(Some(false))) => Ok(Value::Bool(false)),
            (Some(Some(true)), Some(Some(true))) => Ok(Value::Bool(true)),
            (Some(None), Some(Some(true)))
            | (Some(Some(true)), Some(None))
            | (Some(None), Some(None)) => Ok(Value::Null),
            _ => Err(ExecError::TypeError(format!(
                "AND requires BOOL operands, got {} and {}",
                value_type_name(left),
                value_type_name(right)
            ))),
        },
        BinaryOp::Or => match (as_sql_bool(left), as_sql_bool(right)) {
            (Some(Some(true)), Some(_)) | (Some(_), Some(Some(true))) => Ok(Value::Bool(true)),
            (Some(Some(false)), Some(Some(false))) => Ok(Value::Bool(false)),
            (Some(None), Some(Some(false)))
            | (Some(Some(false)), Some(None))
            | (Some(None), Some(None)) => Ok(Value::Null),
            _ => Err(ExecError::TypeError(format!(
                "OR requires BOOL operands, got {} and {}",
                value_type_name(left),
                value_type_name(right)
            ))),
        },
        BinaryOp::Eq
        | BinaryOp::NotEq
        | BinaryOp::Lt
        | BinaryOp::LtEq
        | BinaryOp::Gt
        | BinaryOp::GtEq => {
            if matches!(left, Value::Null) || matches!(right, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = sql_compare(left, right)?;
            let res = match op {
                BinaryOp::Eq => ord == Ordering::Equal,
                BinaryOp::NotEq => ord != Ordering::Equal,
                BinaryOp::Lt => ord == Ordering::Less,
                BinaryOp::LtEq => ord != Ordering::Greater,
                BinaryOp::Gt => ord == Ordering::Greater,
                BinaryOp::GtEq => ord != Ordering::Less,
                _ => unreachable!(),
            };
            Ok(Value::Bool(res))
        }
        BinaryOp::Add | BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div | BinaryOp::Mod => {
            if matches!(left, Value::Null) || matches!(right, Value::Null) {
                return Ok(Value::Null);
            }
            eval_arithmetic(op, left, right)
        }
        BinaryOp::Concat => {
            if matches!(left, Value::Null) || matches!(right, Value::Null) {
                return Ok(Value::Null);
            }
            let mut s = value_to_string(left);
            s.push_str(&value_to_string(right));
            Ok(Value::Text(s))
        }
        BinaryOp::JsonGet => eval_json_get(left, right),
        BinaryOp::JsonGetText => eval_json_get_text(left, right),
        BinaryOp::JsonContains => eval_json_contains(left, right),
    }
}

fn eval_arithmetic(op: BinaryOp, left: &Value, right: &Value) -> Result<Value, ExecError> {
    match (left, right) {
        (Value::Int(a), Value::Int(b)) => match op {
            BinaryOp::Add => a
                .checked_add(*b)
                .map(Value::Int)
                .ok_or_else(|| ExecError::Runtime("integer addition overflow".into())),
            BinaryOp::Sub => a
                .checked_sub(*b)
                .map(Value::Int)
                .ok_or_else(|| ExecError::Runtime("integer subtraction overflow".into())),
            BinaryOp::Mul => a
                .checked_mul(*b)
                .map(Value::Int)
                .ok_or_else(|| ExecError::Runtime("integer multiplication overflow".into())),
            BinaryOp::Div => {
                if *b == 0 {
                    return Err(ExecError::DivisionByZero);
                }
                a.checked_div(*b)
                    .map(Value::Int)
                    .ok_or_else(|| ExecError::Runtime("integer division overflow".into()))
            }
            BinaryOp::Mod => {
                if *b == 0 {
                    return Err(ExecError::DivisionByZero);
                }
                a.checked_rem(*b)
                    .map(Value::Int)
                    .ok_or_else(|| ExecError::Runtime("integer remainder overflow".into()))
            }
            _ => unreachable!(),
        },
        (Value::Decimal(m1, s1), Value::Decimal(m2, s2)) => {
            eval_decimal_arithmetic(op, *m1, *s1, *m2, *s2)
        }
        (Value::Decimal(m1, s1), Value::Int(i)) => {
            eval_decimal_arithmetic(op, *m1, *s1, i128::from(*i), 0)
        }
        (Value::Int(i), Value::Decimal(m2, s2)) => {
            eval_decimal_arithmetic(op, i128::from(*i), 0, *m2, *s2)
        }
        (a, b) if is_numeric(a) && is_numeric(b) => {
            let af = as_f64(a).unwrap();
            let bf = as_f64(b).unwrap();
            let res = match op {
                BinaryOp::Add => af + bf,
                BinaryOp::Sub => af - bf,
                BinaryOp::Mul => af * bf,
                BinaryOp::Div => {
                    if bf == 0.0 {
                        return Err(ExecError::DivisionByZero);
                    }
                    af / bf
                }
                BinaryOp::Mod => {
                    if bf == 0.0 {
                        return Err(ExecError::DivisionByZero);
                    }
                    af % bf
                }
                _ => unreachable!(),
            };
            Ok(Value::Float(res))
        }
        (Value::Text(s), other) if is_numeric(other) || matches!(other, Value::Decimal(_, _)) => {
            if let Ok(i) = s.trim().parse::<i64>() {
                return eval_arithmetic(op, &Value::Int(i), other);
            }
            if let Ok(f) = s.trim().parse::<f64>() {
                if f.is_finite() {
                    return eval_arithmetic(op, &Value::Float(f), other);
                }
            }
            Err(ExecError::TypeError(format!(
                "arithmetic operator {:?} requires numeric operands, got TEXT ('{s}') and {}",
                op,
                value_type_name(other)
            )))
        }
        (other, Value::Text(s)) if is_numeric(other) || matches!(other, Value::Decimal(_, _)) => {
            if let Ok(i) = s.trim().parse::<i64>() {
                return eval_arithmetic(op, other, &Value::Int(i));
            }
            if let Ok(f) = s.trim().parse::<f64>() {
                if f.is_finite() {
                    return eval_arithmetic(op, other, &Value::Float(f));
                }
            }
            Err(ExecError::TypeError(format!(
                "arithmetic operator {:?} requires numeric operands, got {} and TEXT ('{s}')",
                op,
                value_type_name(other)
            )))
        }
        _ => Err(ExecError::TypeError(format!(
            "arithmetic operator {:?} requires numeric operands, got {} and {}",
            op,
            value_type_name(left),
            value_type_name(right)
        ))),
    }
}

/// Evaluates a SQL binary operator, applying `collation` when comparing `TEXT` values.
pub fn eval_binary_collated(
    op: BinaryOp,
    left: &Value,
    right: &Value,
    collation: Option<&str>,
    registry: Option<&CollationRegistry>,
) -> Result<Value, ExecError> {
    match op {
        BinaryOp::Eq
        | BinaryOp::NotEq
        | BinaryOp::Lt
        | BinaryOp::LtEq
        | BinaryOp::Gt
        | BinaryOp::GtEq => {
            if matches!(left, Value::Null) || matches!(right, Value::Null) {
                return Ok(Value::Null);
            }
            let ord = sql_compare_collated(left, right, collation, registry)?;
            let res = match op {
                BinaryOp::Eq => ord == Ordering::Equal,
                BinaryOp::NotEq => ord != Ordering::Equal,
                BinaryOp::Lt => ord == Ordering::Less,
                BinaryOp::LtEq => ord != Ordering::Greater,
                BinaryOp::Gt => ord == Ordering::Greater,
                BinaryOp::GtEq => ord != Ordering::Less,
                _ => unreachable!(),
            };
            Ok(Value::Bool(res))
        }
        other => eval_binary(other, left, right),
    }
}

/// Compares two non-null SQL values using `collation` for `TEXT` operands when provided.
pub fn sql_compare_collated(
    left: &Value,
    right: &Value,
    collation: Option<&str>,
    registry: Option<&CollationRegistry>,
) -> Result<Ordering, ExecError> {
    if let (Value::Text(a), Value::Text(b), Some(cname)) = (left, right, collation) {
        return if let Some(reg) = registry {
            reg.compare(cname, a, b)
        } else {
            compare_builtin_collation(&cname.trim().to_ascii_uppercase(), a, b).ok_or_else(|| {
                ExecError::Unsupported(format!(
                    "collation '{cname}' requires --features locale-icu or register_collation()"
                ))
            })
        };
    }
    sql_compare(left, right)
}

/// Compares two non-null SQL values, promoting `Int`/`Decimal`/`Float`, `Int`/`Timestamp`,
/// `Bool`/`Int`, and string-bound positional parameters (`'42'`, `'2026-12-29 07:15:00'`) seamlessly.
pub fn sql_compare(left: &Value, right: &Value) -> Result<Ordering, ExecError> {
    match (left, right) {
        (Value::Bool(a), Value::Bool(b)) => Ok(a.cmp(b)),
        (Value::Bool(a), Value::Int(b)) => Ok(i64::from(*a).cmp(b)),
        (Value::Int(a), Value::Bool(b)) => Ok(a.cmp(&i64::from(*b))),
        (Value::Bool(a), Value::Text(s)) => parse_bool_text(s)
            .map(|b| a.cmp(&b))
            .ok_or_else(|| ExecError::TypeError(format!("cannot compare BOOL and TEXT ('{s}')"))),
        (Value::Text(s), Value::Bool(b)) => parse_bool_text(s)
            .map(|a| a.cmp(b))
            .ok_or_else(|| ExecError::TypeError(format!("cannot compare TEXT ('{s}') and BOOL"))),
        (Value::Int(a), Value::Int(b)) => Ok(a.cmp(b)),
        (Value::Int(a), Value::Text(s)) => compare_int_with_text(*a, s),
        (Value::Text(s), Value::Int(b)) => compare_int_with_text(*b, s).map(Ordering::reverse),
        (Value::Float(a), Value::Float(b)) => Ok(a.total_cmp(b)),
        (Value::Float(a), Value::Text(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(|b| a.total_cmp(&b))
            .ok_or_else(|| ExecError::TypeError(format!("cannot compare FLOAT and TEXT ('{s}')"))),
        (Value::Text(s), Value::Float(b)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|f| f.is_finite())
            .map(|a| a.total_cmp(b))
            .ok_or_else(|| ExecError::TypeError(format!("cannot compare TEXT ('{s}') and FLOAT"))),
        (Value::Decimal(m1, s1), Value::Decimal(m2, s2)) => Ok(cmp_decimal(*m1, *s1, *m2, *s2)),
        (Value::Decimal(m, s), Value::Int(i)) => Ok(cmp_decimal(*m, *s, i128::from(*i), 0)),
        (Value::Int(i), Value::Decimal(m, s)) => Ok(cmp_decimal(i128::from(*i), 0, *m, *s)),
        (Value::Decimal(m, s), Value::Float(f)) => Ok(decimal_to_f64(*m, *s).total_cmp(f)),
        (Value::Float(f), Value::Decimal(m, s)) => Ok(f.total_cmp(&decimal_to_f64(*m, *s))),
        (Value::Decimal(m, s), Value::Text(txt)) => parse_decimal_str(txt.trim())
            .map(|(m2, s2)| cmp_decimal(*m, *s, m2, s2))
            .ok_or_else(|| {
                ExecError::TypeError(format!("cannot compare DECIMAL and TEXT ('{txt}')"))
            }),
        (Value::Text(txt), Value::Decimal(m, s)) => parse_decimal_str(txt.trim())
            .map(|(m1, s1)| cmp_decimal(m1, s1, *m, *s))
            .ok_or_else(|| {
                ExecError::TypeError(format!("cannot compare TEXT ('{txt}') and DECIMAL"))
            }),
        (Value::Int(a), Value::Float(b)) => Ok((*a as f64).total_cmp(b)),
        (Value::Float(a), Value::Int(b)) => Ok(a.total_cmp(&(*b as f64))),
        (Value::Timestamp(a), Value::Timestamp(b)) => Ok(a.cmp(b)),
        (Value::Timestamp(a), Value::Int(b)) | (Value::Int(a), Value::Timestamp(b)) => Ok(a.cmp(b)),
        (Value::Timestamp(a), Value::Text(s)) => crate::multimodal::parse_timestamp_value_secs(s)
            .map(|b| a.cmp(&b))
            .ok_or_else(|| {
                ExecError::TypeError(format!("cannot compare TIMESTAMP and TEXT ('{s}')"))
            }),
        (Value::Text(s), Value::Timestamp(b)) => crate::multimodal::parse_timestamp_value_secs(s)
            .map(|a| a.cmp(b))
            .ok_or_else(|| {
                ExecError::TypeError(format!("cannot compare TEXT ('{s}') and TIMESTAMP"))
            }),
        (Value::Text(a), Value::Text(b)) => Ok(a.cmp(b)),
        (Value::Blob(a), Value::Blob(b)) => Ok(a.cmp(b)),
        (Value::Uuid(a), Value::Uuid(b)) => Ok(a.cmp(b)),
        (Value::Text(s), Value::Uuid(b)) => parse_uuid_bytes(s)
            .map(|a| a.cmp(b))
            .ok_or_else(|| ExecError::TypeError(format!("cannot compare TEXT ('{s}') and UUID"))),
        (Value::Uuid(a), Value::Text(s)) => parse_uuid_bytes(s)
            .map(|b| a.cmp(&b))
            .ok_or_else(|| ExecError::TypeError(format!("cannot compare UUID and TEXT ('{s}')"))),
        (Value::Ip(a), Value::Ip(b)) => Ok(a.cmp(b)),
        (Value::Text(s), Value::Ip(b)) => s
            .trim()
            .parse::<IpAddr>()
            .map(|a| a.cmp(b))
            .map_err(|_| ExecError::TypeError(format!("cannot compare TEXT ('{s}') and IP"))),
        (Value::Ip(a), Value::Text(s)) => s
            .trim()
            .parse::<IpAddr>()
            .map(|b| a.cmp(&b))
            .map_err(|_| ExecError::TypeError(format!("cannot compare IP and TEXT ('{s}')"))),
        _ => Err(ExecError::TypeError(format!(
            "cannot compare {} and {}",
            value_type_name(left),
            value_type_name(right)
        ))),
    }
}

pub(crate) fn parse_bool_text(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "t" | "yes" => Some(true),
        "false" | "0" | "f" | "no" => Some(false),
        _ => None,
    }
}

fn compare_int_with_text(a: i64, s: &str) -> Result<Ordering, ExecError> {
    let trimmed = s.trim();
    if let Ok(b) = trimmed.parse::<i64>() {
        return Ok(a.cmp(&b));
    }
    if let Ok(bf) = trimmed.parse::<f64>() {
        if bf.is_finite() {
            return Ok((a as f64).total_cmp(&bf));
        }
    }
    Err(ExecError::TypeError(format!(
        "cannot compare INT and TEXT ('{s}')"
    )))
}

/// Total comparison for `ORDER BY` / `GROUP BY` sorting (handles `NULL` placement cleanly).
pub fn compare_values_for_sort(left: &Value, right: &Value) -> Ordering {
    match (left, right) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        _ => sql_compare(left, right)
            .unwrap_or_else(|_| OrderedValue(left.clone()).cmp(&OrderedValue(right.clone()))),
    }
}

/// Casts `val` to SQL `target` type.
pub fn eval_cast(val: &Value, target: DataType) -> Result<Value, ExecError> {
    if matches!(val, Value::Null) {
        return Ok(Value::Null);
    }
    match target {
        DataType::Int => match val {
            Value::Int(i) => Ok(Value::Int(*i)),
            Value::Float(f) => Ok(Value::Int(*f as i64)),
            Value::Decimal(m, s) => rescale_decimal(*m, *s, 0)
                .and_then(|i| i64::try_from(i).ok())
                .map(Value::Int)
                .ok_or_else(|| ExecError::TypeError("DECIMAL value out of INT range".into())),
            Value::Bool(b) => Ok(Value::Int(i64::from(*b))),
            Value::Timestamp(ts) => Ok(Value::Int(*ts)),
            Value::Text(s) => s
                .trim()
                .parse::<i64>()
                .map(Value::Int)
                .map_err(|_| ExecError::TypeError(format!("cannot CAST '{s}' to INT"))),
            other => Err(ExecError::TypeError(format!(
                "cannot CAST {} to INT",
                value_type_name(other)
            ))),
        },
        DataType::Float => match val {
            Value::Float(f) => Ok(Value::Float(*f)),
            Value::Int(i) => Ok(Value::Float(*i as f64)),
            Value::Decimal(m, s) => Ok(Value::Float(decimal_to_f64(*m, *s))),
            Value::Bool(b) => Ok(Value::Float(if *b { 1.0 } else { 0.0 })),
            Value::Text(s) => s
                .trim()
                .parse::<f64>()
                .map(Value::Float)
                .map_err(|_| ExecError::TypeError(format!("cannot CAST '{s}' to FLOAT"))),
            other => Err(ExecError::TypeError(format!(
                "cannot CAST {} to FLOAT",
                value_type_name(other)
            ))),
        },
        DataType::Decimal(p, s) => cast_to_decimal(val, p, s),
        DataType::Text => Ok(Value::Text(value_to_string(val))),
        DataType::Bool => match val {
            Value::Bool(b) => Ok(Value::Bool(*b)),
            Value::Int(i) => Ok(Value::Bool(*i != 0)),
            Value::Text(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "t" | "yes" => Ok(Value::Bool(true)),
                "false" | "0" | "f" | "no" => Ok(Value::Bool(false)),
                _ => Err(ExecError::TypeError(format!("cannot CAST '{s}' to BOOL"))),
            },
            other => Err(ExecError::TypeError(format!(
                "cannot CAST {} to BOOL",
                value_type_name(other)
            ))),
        },
        DataType::Blob => match val {
            Value::Blob(b) => Ok(Value::Blob(b.clone())),
            Value::Text(s) => Ok(Value::Blob(s.as_bytes().to_vec())),
            other => Err(ExecError::TypeError(format!(
                "cannot CAST {} to BLOB",
                value_type_name(other)
            ))),
        },
        DataType::Timestamp => match val {
            Value::Timestamp(ts) => Ok(Value::Timestamp(*ts)),
            Value::Int(i) => Ok(Value::Timestamp(*i)),
            Value::Text(s) => crate::multimodal::parse_timestamp_value_secs(s)
                .map(Value::Timestamp)
                .ok_or_else(|| ExecError::TypeError(format!("cannot CAST '{s}' to TIMESTAMP"))),
            other => Err(ExecError::TypeError(format!(
                "cannot CAST {} to TIMESTAMP",
                value_type_name(other)
            ))),
        },
        DataType::Uuid => match val {
            Value::Uuid(u) => Ok(Value::Uuid(*u)),
            Value::Text(s) => parse_uuid_bytes(s)
                .map(Value::Uuid)
                .ok_or_else(|| ExecError::TypeError(format!("cannot CAST '{s}' to UUID"))),
            other => Err(ExecError::TypeError(format!(
                "cannot CAST {} to UUID",
                value_type_name(other)
            ))),
        },
        DataType::Ip => match val {
            Value::Ip(ip) => Ok(Value::Ip(*ip)),
            Value::Text(s) => s
                .trim()
                .parse::<IpAddr>()
                .map(Value::Ip)
                .map_err(|_| ExecError::TypeError(format!("cannot CAST '{s}' to IP"))),
            other => Err(ExecError::TypeError(format!(
                "cannot CAST {} to IP",
                value_type_name(other)
            ))),
        },
        DataType::Jsonb => match val {
            Value::Blob(b) => Ok(Value::Blob(b.clone())),
            Value::Text(s) => Ok(Value::Text(s.clone())),
            other => Ok(Value::Text(value_to_string(other))),
        },
        DataType::Vector(dim) => match val {
            Value::Blob(b) if dim.checked_mul(4).is_some_and(|n| b.len() == n) => {
                Ok(Value::Blob(b.clone()))
            }
            _ => Err(ExecError::TypeError(format!(
                "cannot CAST {} to VECTOR({dim})",
                value_type_name(val)
            ))),
        },
    }
}

fn eval_scalar_function(
    name: &str,
    args: &[FunctionArg],
    schema: &RowSchema,
    row: &[Value],
    params: &[Value],
    subquery_eval: Option<SubqueryEval<'_>>,
) -> Result<Value, ExecError> {
    let eval_args = || -> Result<Vec<Value>, ExecError> {
        let mut out = Vec::with_capacity(args.len());
        for a in args {
            match a {
                FunctionArg::Expr(e) => {
                    out.push(eval_expr_row(e, schema, row, params, subquery_eval)?);
                }
                FunctionArg::Wildcard => {
                    return Err(ExecError::TypeError(format!(
                        "wildcard '*' not allowed in scalar function '{name}'"
                    )));
                }
            }
        }
        Ok(out)
    };

    match name.to_ascii_uppercase().as_str() {
        "COALESCE" | "IFNULL" => {
            if args.is_empty() {
                return Err(ExecError::TypeError(format!(
                    "{name} requires at least 1 argument"
                )));
            }
            for a in args {
                let FunctionArg::Expr(e) = a else {
                    return Err(ExecError::TypeError("invalid wildcard in COALESCE".into()));
                };
                let v = eval_expr_row(e, schema, row, params, subquery_eval)?;
                if !matches!(v, Value::Null) {
                    return Ok(v);
                }
            }
            Ok(Value::Null)
        }
        "NULLIF" => {
            let vals = eval_args()?;
            if vals.len() != 2 {
                return Err(ExecError::TypeError("NULLIF requires 2 arguments".into()));
            }
            if matches!(vals[0], Value::Null) || matches!(vals[1], Value::Null) {
                return Ok(vals[0].clone());
            }
            if matches!(
                eval_binary(BinaryOp::Eq, &vals[0], &vals[1])?,
                Value::Bool(true)
            ) {
                Ok(Value::Null)
            } else {
                Ok(vals[0].clone())
            }
        }
        "LOWER" => {
            let vals = eval_args()?;
            expect_arity("LOWER", &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_lowercase())),
                other => Err(ExecError::TypeError(format!(
                    "LOWER expects TEXT, got {}",
                    value_type_name(other)
                ))),
            }
        }
        "UPPER" => {
            let vals = eval_args()?;
            expect_arity("UPPER", &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.to_uppercase())),
                other => Err(ExecError::TypeError(format!(
                    "UPPER expects TEXT, got {}",
                    value_type_name(other)
                ))),
            }
        }
        "LENGTH" | "CHAR_LENGTH" | "CHARACTER_LENGTH" => {
            let vals = eval_args()?;
            expect_arity(name, &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Int(s.chars().count() as i64)),
                Value::Blob(b) => Ok(Value::Int(b.len() as i64)),
                other => Ok(Value::Int(value_to_string(other).chars().count() as i64)),
            }
        }
        "OCTET_LENGTH" => {
            let vals = eval_args()?;
            expect_arity(name, &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Int(s.len() as i64)),
                Value::Blob(b) => Ok(Value::Int(b.len() as i64)),
                other => Ok(Value::Int(value_to_string(other).len() as i64)),
            }
        }
        "TRIM" => {
            let vals = eval_args()?;
            expect_arity("TRIM", &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Text(s) => Ok(Value::Text(s.trim().to_string())),
                other => Err(ExecError::TypeError(format!(
                    "TRIM expects TEXT, got {}",
                    value_type_name(other)
                ))),
            }
        }
        "SUBSTR" | "SUBSTRING" => {
            let vals = eval_args()?;
            if vals.len() < 2 || vals.len() > 3 {
                return Err(ExecError::TypeError(
                    "SUBSTR requires 2 or 3 arguments".into(),
                ));
            }
            if vals.iter().any(|v| matches!(v, Value::Null)) {
                return Ok(Value::Null);
            }
            let Value::Text(s) = &vals[0] else {
                return Err(ExecError::TypeError("SUBSTR arg 1 must be TEXT".into()));
            };
            let Value::Int(start_1based) = vals[1] else {
                return Err(ExecError::TypeError("SUBSTR arg 2 must be INT".into()));
            };
            let chars: Vec<char> = s.chars().collect();
            let start = if start_1based <= 1 {
                0usize
            } else {
                (start_1based - 1) as usize
            };
            if start >= chars.len() {
                return Ok(Value::Text(String::new()));
            }
            let len = if vals.len() == 3 {
                let Value::Int(n) = vals[2] else {
                    return Err(ExecError::TypeError("SUBSTR arg 3 must be INT".into()));
                };
                n.max(0) as usize
            } else {
                chars.len() - start
            };
            let end = (start + len).min(chars.len());
            Ok(Value::Text(chars[start..end].iter().collect()))
        }
        "ABS" => {
            let vals = eval_args()?;
            expect_arity("ABS", &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => i
                    .checked_abs()
                    .map(Value::Int)
                    .ok_or_else(|| ExecError::Runtime("ABS integer overflow".into())),
                Value::Float(f) => Ok(Value::Float(f.abs())),
                Value::Decimal(m, s) => m
                    .checked_abs()
                    .map(|am| Value::Decimal(am, *s))
                    .ok_or_else(|| ExecError::Runtime("ABS DECIMAL overflow".into())),
                other => Err(ExecError::TypeError(format!(
                    "ABS expects numeric value, got {}",
                    value_type_name(other)
                ))),
            }
        }
        "ROUND" => {
            let vals = eval_args()?;
            if vals.is_empty() || vals.len() > 2 {
                return Err(ExecError::TypeError(
                    "ROUND requires 1 or 2 arguments".into(),
                ));
            }
            if matches!(vals[0], Value::Null) {
                return Ok(Value::Null);
            }
            let digits = if vals.len() == 2 {
                match vals[1] {
                    Value::Null => return Ok(Value::Null),
                    Value::Int(d) => d as i32,
                    _ => return Err(ExecError::TypeError("ROUND precision must be INT".into())),
                }
            } else {
                0
            };
            if let Value::Decimal(m, s) = vals[0] {
                let target_s = digits.clamp(0, i32::from(dinkydb_core::MAX_DECIMAL_SCALE)) as u8;
                let rm = rescale_decimal(m, s, target_s)
                    .ok_or_else(|| ExecError::Runtime("ROUND DECIMAL overflow".into()))?;
                return Ok(Value::Decimal(rm, target_s));
            }
            let x = as_f64(&vals[0]).ok_or_else(|| {
                ExecError::TypeError(format!(
                    "ROUND expects numeric value, got {}",
                    value_type_name(&vals[0])
                ))
            })?;
            let factor = 10f64.powi(digits);
            let rounded = (x * factor).round() / factor;
            Ok(Value::Float(if rounded == 0.0 { 0.0 } else { rounded }))
        }
        "CEIL" | "CEILING" => {
            let vals = eval_args()?;
            expect_arity(name, &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => Ok(Value::Int(*i)),
                Value::Float(f) => Ok(Value::Float(f.ceil())),
                other => Err(ExecError::TypeError(format!(
                    "CEIL expects numeric value, got {}",
                    value_type_name(other)
                ))),
            }
        }
        "FLOOR" => {
            let vals = eval_args()?;
            expect_arity("FLOOR", &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => Ok(Value::Int(*i)),
                Value::Float(f) => Ok(Value::Float(f.floor())),
                other => Err(ExecError::TypeError(format!(
                    "FLOOR expects numeric value, got {}",
                    value_type_name(other)
                ))),
            }
        }
        "TYPEOF" => {
            let vals = eval_args()?;
            expect_arity("TYPEOF", &vals, 1)?;
            Ok(Value::Text(value_type_name(&vals[0]).to_ascii_lowercase()))
        }
        "IF" => {
            if args.len() != 3 {
                return Err(ExecError::TypeError("IF expects 3 arguments".into()));
            }
            let (FunctionArg::Expr(cond_e), FunctionArg::Expr(t_e), FunctionArg::Expr(f_e)) =
                (&args[0], &args[1], &args[2])
            else {
                return Err(ExecError::TypeError(
                    "wildcard '*' not allowed in IF".into(),
                ));
            };
            let cond = eval_expr_row(cond_e, schema, row, params, subquery_eval)?;
            if is_truthy(&cond) {
                eval_expr_row(t_e, schema, row, params, subquery_eval)
            } else {
                eval_expr_row(f_e, schema, row, params, subquery_eval)
            }
        }
        "CONCAT" => {
            let vals = eval_args()?;
            if vals.is_empty() {
                return Err(ExecError::TypeError(
                    "CONCAT requires at least 1 argument".into(),
                ));
            }
            let mut out = String::new();
            for v in vals {
                if matches!(v, Value::Null) {
                    return Ok(Value::Null);
                }
                out.push_str(&value_to_string(&v));
            }
            Ok(Value::Text(out))
        }
        "REPLACE" => {
            let vals = eval_args()?;
            expect_arity("REPLACE", &vals, 3)?;
            if vals.iter().any(|v| matches!(v, Value::Null)) {
                return Ok(Value::Null);
            }
            let (Value::Text(s), Value::Text(from), Value::Text(to)) =
                (&vals[0], &vals[1], &vals[2])
            else {
                return Err(ExecError::TypeError(
                    "REPLACE expects 3 TEXT arguments".into(),
                ));
            };
            Ok(Value::Text(s.replace(from.as_str(), to.as_str())))
        }
        "NOW" | "UTC_TIMESTAMP" | "CURRENT_TIMESTAMP" => {
            let vals = eval_args()?;
            expect_arity(name, &vals, 0)?;
            Ok(Value::Timestamp(unix_secs_now()))
        }
        "CURDATE" | "CURRENT_DATE" | "UTC_DATE" => {
            let vals = eval_args()?;
            expect_arity(name, &vals, 0)?;
            Ok(Value::Text(format_unix_utc(unix_secs_now(), false)))
        }
        "DATE" | "YEAR" | "MONTH" | "DAY" | "DAYOFMONTH" | "DAYOFWEEK" | "HOUR" | "MINUTE"
        | "SECOND" => {
            let vals = eval_args()?;
            expect_arity(name, &vals, 1)?;
            eval_date_part(&name.to_ascii_uppercase(), &vals[0])
        }
        "__INTERVAL_MONTHS" => {
            let vals = eval_args()?;
            expect_arity("__INTERVAL_MONTHS", &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => Ok(Value::Text(format!("\x00MONTHS:{i}"))),
                Value::Float(f) => Ok(Value::Text(format!("\x00MONTHS:{}", *f as i64))),
                Value::Text(s) => {
                    let i = s.trim().parse::<i64>().map_err(|_| {
                        ExecError::TypeError(format!("invalid MONTH/YEAR interval '{s}'"))
                    })?;
                    Ok(Value::Text(format!("\x00MONTHS:{i}")))
                }
                other => Err(ExecError::TypeError(format!(
                    "MONTH/YEAR interval must be numeric, got {}",
                    value_type_name(other)
                ))),
            }
        }
        "TIMESTAMPDIFF" => {
            let vals = eval_args()?;
            expect_arity("TIMESTAMPDIFF", &vals, 3)?;
            eval_timestampdiff(&vals[0], &vals[1], &vals[2])
        }
        "TIMESTAMPADD" => {
            let vals = eval_args()?;
            expect_arity("TIMESTAMPADD", &vals, 3)?;
            eval_timestampadd(&vals[0], &vals[1], &vals[2])
        }
        "DATEDIFF" => {
            let vals = eval_args()?;
            expect_arity("DATEDIFF", &vals, 2)?;
            eval_datediff(&vals[0], &vals[1])
        }
        "DATE_FORMAT" => {
            let vals = eval_args()?;
            expect_arity("DATE_FORMAT", &vals, 2)?;
            eval_date_format(&vals[0], &vals[1])
        }
        "FIELD" => {
            let vals = eval_args()?;
            if vals.len() < 2 {
                return Err(ExecError::TypeError(
                    "FIELD requires at least 2 arguments".into(),
                ));
            }
            if matches!(vals[0], Value::Null) {
                return Ok(Value::Int(0));
            }
            for (idx, item) in vals[1..].iter().enumerate() {
                if !matches!(item, Value::Null)
                    && sql_compare(&vals[0], item).is_ok_and(|o| o == Ordering::Equal)
                {
                    return Ok(Value::Int((idx + 1) as i64));
                }
            }
            Ok(Value::Int(0))
        }
        "GREATEST" | "LEAST" => {
            let is_max = name.eq_ignore_ascii_case("GREATEST");
            let vals = eval_args()?;
            if vals.is_empty() {
                return Err(ExecError::TypeError(format!(
                    "{name} requires at least 1 argument"
                )));
            }
            if vals.iter().any(|v| matches!(v, Value::Null)) {
                return Ok(Value::Null);
            }
            let mut best = vals[0].clone();
            for item in &vals[1..] {
                let ord = sql_compare(item, &best)?;
                if (is_max && ord == Ordering::Greater) || (!is_max && ord == Ordering::Less) {
                    best = item.clone();
                }
            }
            Ok(best)
        }
        "FIND_IN_SET" => {
            let vals = eval_args()?;
            expect_arity("FIND_IN_SET", &vals, 2)?;
            if matches!(vals[0], Value::Null) || matches!(vals[1], Value::Null) {
                return Ok(Value::Null);
            }
            let needle = value_to_string(&vals[0]);
            let csv = value_to_string(&vals[1]);
            if csv.is_empty() {
                return Ok(Value::Int(0));
            }
            for (idx, part) in csv.split(',').enumerate() {
                if part == needle {
                    return Ok(Value::Int((idx + 1) as i64));
                }
            }
            Ok(Value::Int(0))
        }
        "SUBSTRING_INDEX" => {
            let vals = eval_args()?;
            expect_arity("SUBSTRING_INDEX", &vals, 3)?;
            if vals.iter().any(|v| matches!(v, Value::Null)) {
                return Ok(Value::Null);
            }
            let s = value_to_string(&vals[0]);
            let delim = value_to_string(&vals[1]);
            let count = match &vals[2] {
                Value::Int(i) => *i,
                Value::Text(t) => t.trim().parse::<i64>().map_err(|_| {
                    ExecError::TypeError("SUBSTRING_INDEX count must be INT".into())
                })?,
                _ => {
                    return Err(ExecError::TypeError(
                        "SUBSTRING_INDEX count must be INT".into(),
                    ))
                }
            };
            if delim.is_empty() || count == 0 {
                return Ok(Value::Text(String::new()));
            }
            let parts: Vec<&str> = s.split(&delim).collect();
            if count > 0 {
                let take = (count as usize).min(parts.len());
                Ok(Value::Text(parts[..take].join(&delim)))
            } else {
                let take = count.unsigned_abs() as usize;
                let start = parts.len().saturating_sub(take);
                Ok(Value::Text(parts[start..].join(&delim)))
            }
        }
        "LEFT" | "RIGHT" => {
            let is_left = name.eq_ignore_ascii_case("LEFT");
            let vals = eval_args()?;
            expect_arity(name, &vals, 2)?;
            if matches!(vals[0], Value::Null) || matches!(vals[1], Value::Null) {
                return Ok(Value::Null);
            }
            let s = value_to_string(&vals[0]);
            let n = match &vals[1] {
                Value::Int(i) => (*i).max(0) as usize,
                Value::Text(t) => t.trim().parse::<i64>().unwrap_or(0).max(0) as usize,
                _ => return Err(ExecError::TypeError(format!("{name} length must be INT"))),
            };
            let chars: Vec<char> = s.chars().collect();
            let out: String = if is_left {
                chars.into_iter().take(n).collect()
            } else {
                let skip = chars.len().saturating_sub(n);
                chars.into_iter().skip(skip).collect()
            };
            Ok(Value::Text(out))
        }
        "LOCATE" | "INSTR" => {
            let is_locate = name.eq_ignore_ascii_case("LOCATE");
            let vals = eval_args()?;
            if (is_locate && (vals.len() < 2 || vals.len() > 3)) || (!is_locate && vals.len() != 2)
            {
                return Err(ExecError::TypeError(format!("invalid arity for {name}")));
            }
            if vals.iter().any(|v| matches!(v, Value::Null)) {
                return Ok(Value::Null);
            }
            let (needle, hay) = if is_locate {
                (value_to_string(&vals[0]), value_to_string(&vals[1]))
            } else {
                (value_to_string(&vals[1]), value_to_string(&vals[0]))
            };
            let start_1based = if is_locate && vals.len() == 3 {
                match &vals[2] {
                    Value::Int(i) => *i,
                    _ => return Err(ExecError::TypeError("LOCATE pos must be INT".into())),
                }
            } else {
                1
            };
            if start_1based < 1 {
                return Ok(Value::Int(0));
            }
            let hay_chars: Vec<char> = hay.chars().collect();
            let start_idx = (start_1based - 1) as usize;
            if start_idx > hay_chars.len() {
                return Ok(Value::Int(0));
            }
            let tail: String = hay_chars[start_idx..].iter().collect();
            if let Some(byte_off) = tail.find(&needle) {
                let char_off = tail[..byte_off].chars().count();
                Ok(Value::Int((start_idx + char_off + 1) as i64))
            } else {
                Ok(Value::Int(0))
            }
        }
        "LPAD" | "RPAD" => {
            let is_left = name.eq_ignore_ascii_case("LPAD");
            let vals = eval_args()?;
            expect_arity(name, &vals, 3)?;
            if vals.iter().any(|v| matches!(v, Value::Null)) {
                return Ok(Value::Null);
            }
            let s: Vec<char> = value_to_string(&vals[0]).chars().collect();
            let target_len = match &vals[1] {
                Value::Int(i) if *i >= 0 => *i as usize,
                Value::Int(_) => return Ok(Value::Null),
                _ => return Err(ExecError::TypeError(format!("{name} len must be INT"))),
            };
            let pad: Vec<char> = value_to_string(&vals[2]).chars().collect();
            if target_len <= s.len() {
                return Ok(Value::Text(s[..target_len].iter().collect()));
            }
            if pad.is_empty() {
                return Ok(Value::Text(String::new()));
            }
            let needed = target_len - s.len();
            let padding: String = (0..needed).map(|i| pad[i % pad.len()]).collect();
            let base: String = s.into_iter().collect();
            Ok(Value::Text(if is_left {
                format!("{padding}{base}")
            } else {
                format!("{base}{padding}")
            }))
        }
        "MD5" => {
            let vals = eval_args()?;
            expect_arity("MD5", &vals, 1)?;
            eval_md5(&vals[0])
        }
        "CRC32" => {
            let vals = eval_args()?;
            expect_arity("CRC32", &vals, 1)?;
            eval_crc32(&vals[0])
        }
        "HEX" => {
            let vals = eval_args()?;
            expect_arity("HEX", &vals, 1)?;
            match &vals[0] {
                Value::Null => Ok(Value::Null),
                Value::Int(i) => Ok(Value::Text(format!("{:X}", *i as u64))),
                Value::Blob(b) => Ok(Value::Text(hex_encode(b).to_ascii_uppercase())),
                Value::Text(s) => Ok(Value::Text(hex_encode(s.as_bytes()).to_ascii_uppercase())),
                other => Ok(Value::Text(
                    hex_encode(value_to_string(other).as_bytes()).to_ascii_uppercase(),
                )),
            }
        }
        "UNHEX" => {
            let vals = eval_args()?;
            expect_arity("UNHEX", &vals, 1)?;
            if matches!(vals[0], Value::Null) {
                return Ok(Value::Null);
            }
            let s = value_to_string(&vals[0]);
            let padded = if s.len() % 2 == 1 { format!("0{s}") } else { s };
            let bytes = padded.as_bytes();
            let mut out = Vec::with_capacity(bytes.len() / 2);
            for i in 0..(bytes.len() / 2) {
                let (Some(hi), Some(lo)) = (hex_nibble(bytes[i * 2]), hex_nibble(bytes[i * 2 + 1]))
                else {
                    return Ok(Value::Null);
                };
                out.push((hi << 4) | lo);
            }
            Ok(Value::Blob(out))
        }
        "UNIX_TIMESTAMP" => {
            let vals = eval_args()?;
            if vals.len() > 1 {
                return Err(ExecError::TypeError(
                    "UNIX_TIMESTAMP expects 0 or 1 argument".into(),
                ));
            }
            eval_unix_timestamp(vals.first())
        }
        "FROM_UNIXTIME" => {
            let vals = eval_args()?;
            expect_arity("FROM_UNIXTIME", &vals, 1)?;
            eval_from_unixtime(&vals[0])
        }
        "DATE_ADD" => {
            let vals = eval_args()?;
            expect_arity("DATE_ADD", &vals, 2)?;
            eval_date_add_sub(&vals[0], &vals[1], 1)
        }
        "DATE_SUB" => {
            let vals = eval_args()?;
            expect_arity("DATE_SUB", &vals, 2)?;
            eval_date_add_sub(&vals[0], &vals[1], -1)
        }
        "JSON_EXTRACT" => {
            let vals = eval_args()?;
            expect_arity("JSON_EXTRACT", &vals, 2)?;
            eval_json_extract(&vals[0], &vals[1])
        }
        "JSON_UNQUOTE" => {
            let vals = eval_args()?;
            expect_arity("JSON_UNQUOTE", &vals, 1)?;
            eval_json_unquote(&vals[0])
        }
        "JSON_CONTAINS" => {
            let vals = eval_args()?;
            expect_arity("JSON_CONTAINS", &vals, 2)?;
            eval_json_contains(&vals[0], &vals[1])
        }
        "JSON_VALID" => {
            let vals = eval_args()?;
            expect_arity("JSON_VALID", &vals, 1)?;
            eval_json_valid(&vals[0])
        }
        "VEC_FROMTEXT" => {
            let vals = eval_args()?;
            expect_arity("VEC_FromText", &vals, 1)?;
            eval_vec_from_text(&vals[0])
        }
        "VEC_DISTANCE_COSINE" => {
            let vals = eval_args()?;
            expect_arity("VEC_DISTANCE_COSINE", &vals, 2)?;
            eval_vec_distance_cosine(&vals[0], &vals[1])
        }
        "VEC_COSINE" => {
            let vals = eval_args()?;
            expect_arity("VEC_COSINE", &vals, 2)?;
            eval_vec_cosine(&vals[0], &vals[1])
        }
        "VEC_L2" => {
            let vals = eval_args()?;
            expect_arity("VEC_L2", &vals, 2)?;
            eval_vec_l2(&vals[0], &vals[1])
        }
        "VEC_L2_SQ" => {
            let vals = eval_args()?;
            expect_arity("VEC_L2_SQ", &vals, 2)?;
            eval_vec_l2_sq(&vals[0], &vals[1])
        }
        "VEC_DOT" => {
            let vals = eval_args()?;
            expect_arity("VEC_DOT", &vals, 2)?;
            eval_vec_dot(&vals[0], &vals[1])
        }
        "VEC_DIMS" => {
            let vals = eval_args()?;
            expect_arity("VEC_DIMS", &vals, 1)?;
            eval_vec_dims(&vals[0])
        }
        "BM25_MATCH" => {
            let vals = eval_args()?;
            expect_arity("BM25_MATCH", &vals, 2)?;
            eval_bm25_match(&vals[0], &vals[1])
        }
        other => Err(ExecError::Unsupported(format!(
            "unknown scalar function '{other}'"
        ))),
    }
}

fn expect_arity(name: &str, vals: &[Value], expected: usize) -> Result<(), ExecError> {
    if vals.len() != expected {
        return Err(ExecError::TypeError(format!(
            "{name} expects {expected} argument(s), got {}",
            vals.len()
        )));
    }
    Ok(())
}

/// Guaranteed `O(n * m)` SQL `LIKE` matcher (`%` = 0+ chars, `_` = 1 char, zero exponential backtracking).
/// Uses zero-allocation ASCII/SIMD fast paths (`dinkydb_hw::scan_byte`) before falling back to UTF-8 `Vec<char>`.
pub fn sql_like_match(text: &str, pattern: &str) -> bool {
    let pb = pattern.as_bytes();
    let tb = text.as_bytes();
    // 1. Fast path for common wildcard-free / single-substring patterns (UTF-8 safe since `%`/`_` are ASCII).
    if !pb.contains(&b'_') {
        if pb.is_empty() {
            return tb.is_empty();
        }
        if pb.iter().all(|&b| b == b'%') {
            return true;
        }
        let lead = pb[0] == b'%';
        let trail = pb.len() > 1 && pb[pb.len() - 1] == b'%';
        let core = match (lead, trail) {
            (true, true) => &pb[1..pb.len() - 1],
            (true, false) => &pb[1..],
            (false, true) => &pb[..pb.len() - 1],
            (false, false) => pb,
        };
        if !core.contains(&b'%') {
            return match (lead, trail) {
                (false, false) => tb == core,
                (false, true) => tb.starts_with(core),
                (true, false) => tb.ends_with(core),
                (true, true) => simd_contains_bytes(tb, core),
            };
        }
    }
    // 2. Zero-alloc ASCII two-pointer matcher.
    if text.is_ascii() && pattern.is_ascii() {
        return sql_like_match_bytes(tb, pb);
    }
    // 3. Full Unicode char-level matcher.
    let s: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut si, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_si) = (None, 0usize);

    while si < s.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == s[si]) {
            si += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

#[inline]
fn simd_contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut pos = 0usize;
    while pos <= last_start {
        let hit = dinkydb_hw::scan_byte(haystack, first, pos);
        if hit > last_start {
            return false;
        }
        if haystack[hit..hit + needle.len()] == *needle {
            return true;
        }
        pos = hit + 1;
    }
    false
}

#[inline]
fn sql_like_match_bytes(s: &[u8], p: &[u8]) -> bool {
    let (mut si, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_si) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'_' || p[pi] == s[si]) {
            si += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'%' {
            star_pi = Some(pi);
            star_si = si;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_si += 1;
            si = star_si;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'%' {
        pi += 1;
    }
    pi == p.len()
}

/// Returns `true` if the function name is a recognized SQL aggregate function.
pub fn is_aggregate_function_name(name: &str) -> bool {
    matches!(
        name.to_ascii_uppercase().as_str(),
        "COUNT" | "SUM" | "AVG" | "MIN" | "MAX" | "GROUP_CONCAT"
    )
}

/// Returns `true` if `expr` contains an un-windowed aggregate function call.
pub fn contains_aggregate(expr: &Expr) -> bool {
    match expr {
        Expr::FunctionCall {
            name, args, over, ..
        } => {
            if over.is_none() && is_aggregate_function_name(name) {
                return true;
            }
            args.iter().any(|a| match a {
                FunctionArg::Wildcard => false,
                FunctionArg::Expr(e) => contains_aggregate(e),
            })
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Nested(expr) => contains_aggregate(expr),
        Expr::Binary { left, right, .. } => contains_aggregate(left) || contains_aggregate(right),
        Expr::InList { expr, list, .. } => {
            contains_aggregate(expr) || list.iter().any(contains_aggregate)
        }
        Expr::Between {
            expr, low, high, ..
        } => contains_aggregate(expr) || contains_aggregate(low) || contains_aggregate(high),
        Expr::Like { expr, pattern, .. } => contains_aggregate(expr) || contains_aggregate(pattern),
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            operand.as_deref().is_some_and(contains_aggregate)
                || when_clauses
                    .iter()
                    .any(|(w, t)| contains_aggregate(w) || contains_aggregate(t))
                || else_clause.as_deref().is_some_and(contains_aggregate)
        }
        _ => false,
    }
}

/// Returns `true` if `expr` contains a window function call (`OVER (...)`).
pub fn contains_window(expr: &Expr) -> bool {
    match expr {
        Expr::FunctionCall { args, over, .. } => {
            if over.is_some() {
                return true;
            }
            args.iter().any(|a| match a {
                FunctionArg::Wildcard => false,
                FunctionArg::Expr(e) => contains_window(e),
            })
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Nested(expr) => contains_window(expr),
        Expr::Binary { left, right, .. } => contains_window(left) || contains_window(right),
        Expr::InList { expr, list, .. } => {
            contains_window(expr) || list.iter().any(contains_window)
        }
        Expr::Between {
            expr, low, high, ..
        } => contains_window(expr) || contains_window(low) || contains_window(high),
        Expr::Like { expr, pattern, .. } => contains_window(expr) || contains_window(pattern),
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            operand.as_deref().is_some_and(contains_window)
                || when_clauses
                    .iter()
                    .any(|(w, t)| contains_window(w) || contains_window(t))
                || else_clause.as_deref().is_some_and(contains_window)
        }
        _ => false,
    }
}

/// Collects all [`ColumnRef`]s referenced inside `expr` (excluding nested subqueries).
pub fn collect_column_refs(expr: &Expr, out: &mut Vec<ColumnRef>) {
    match expr {
        Expr::Column(c) => out.push(c.clone()),
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => collect_column_refs(expr, out),
        Expr::Binary { left, right, .. } => {
            collect_column_refs(left, out);
            collect_column_refs(right, out);
        }
        Expr::InList { expr, list, .. } => {
            collect_column_refs(expr, out);
            for item in list {
                collect_column_refs(item, out);
            }
        }
        Expr::InSubquery { expr, .. } => collect_column_refs(expr, out),
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_column_refs(expr, out);
            collect_column_refs(low, out);
            collect_column_refs(high, out);
        }
        Expr::Like { expr, pattern, .. } => {
            collect_column_refs(expr, out);
            collect_column_refs(pattern, out);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                collect_column_refs(op, out);
            }
            for (w, t) in when_clauses {
                collect_column_refs(w, out);
                collect_column_refs(t, out);
            }
            if let Some(el) = else_clause {
                collect_column_refs(el, out);
            }
        }
        Expr::FunctionCall { args, over, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    collect_column_refs(e, out);
                }
            }
            if let Some(w) = over {
                for p in &w.partition_by {
                    collect_column_refs(p, out);
                }
                for ob in &w.order_by {
                    collect_column_refs(&ob.expr, out);
                }
                if let Some(f) = &w.frame {
                    if let WindowFrameBound::Preceding(e) | WindowFrameBound::Following(e) =
                        &f.start
                    {
                        collect_column_refs(e, out);
                    }
                    if let Some(WindowFrameBound::Preceding(e) | WindowFrameBound::Following(e)) =
                        &f.end
                    {
                        collect_column_refs(e, out);
                    }
                }
            }
        }
        Expr::Literal(_) | Expr::Param(_) | Expr::Exists { .. } | Expr::Subquery(_) => {}
    }
}

/// Derives a concise display name for an unaliased projection expression.
pub fn default_expr_name(expr: &Expr) -> String {
    match expr {
        Expr::Column(ColumnRef { column, .. }) => column.clone(),
        Expr::Nested(inner) | Expr::Collate { expr: inner, .. } => default_expr_name(inner),
        Expr::FunctionCall { name, args, .. } => {
            let arg_str: Vec<String> = args
                .iter()
                .map(|a| match a {
                    FunctionArg::Wildcard => "*".to_string(),
                    FunctionArg::Expr(e) => default_expr_name(e),
                })
                .collect();
            format!("{}({})", name.to_ascii_lowercase(), arg_str.join(", "))
        }
        Expr::Literal(lit) => value_to_string(&lit.to_value()),
        _ => "?column?".to_string(),
    }
}

fn eval_decimal_arithmetic(
    op: BinaryOp,
    m1: i128,
    s1: u8,
    m2: i128,
    s2: u8,
) -> Result<Value, ExecError> {
    match op {
        BinaryOp::Add => decimal_add(m1, s1, m2, s2)
            .map(|(m, s)| Value::Decimal(m, s))
            .ok_or_else(|| ExecError::Runtime("DECIMAL addition overflow".into())),
        BinaryOp::Sub => decimal_sub(m1, s1, m2, s2)
            .map(|(m, s)| Value::Decimal(m, s))
            .ok_or_else(|| ExecError::Runtime("DECIMAL subtraction overflow".into())),
        BinaryOp::Mul => decimal_mul(m1, s1, m2, s2)
            .map(|(m, s)| Value::Decimal(m, s))
            .ok_or_else(|| ExecError::Runtime("DECIMAL multiplication overflow".into())),
        BinaryOp::Div => {
            if m2 == 0 {
                return Err(ExecError::DivisionByZero);
            }
            decimal_div(m1, s1, m2, s2)
                .map(|(m, s)| Value::Decimal(m, s))
                .ok_or_else(|| ExecError::Runtime("DECIMAL division overflow".into()))
        }
        BinaryOp::Mod => {
            if m2 == 0 {
                return Err(ExecError::DivisionByZero);
            }
            decimal_rem(m1, s1, m2, s2)
                .map(|(m, s)| Value::Decimal(m, s))
                .ok_or_else(|| ExecError::Runtime("DECIMAL remainder overflow".into()))
        }
        _ => unreachable!(),
    }
}

pub fn cast_to_decimal(val: &Value, precision: u8, scale: u8) -> Result<Value, ExecError> {
    let (m, vs) = match val {
        Value::Decimal(m, s) => (*m, *s),
        Value::Int(i) => (i128::from(*i), 0),
        Value::Bool(b) => (i128::from(*b), 0),
        Value::Float(f) if f.is_finite() => {
            parse_decimal_str(&format!("{f}")).ok_or_else(|| {
                ExecError::TypeError(format!("cannot CAST {f} to DECIMAL({precision},{scale})"))
            })?
        }
        Value::Text(txt) => parse_decimal_str(txt).ok_or_else(|| {
            ExecError::TypeError(format!(
                "cannot CAST '{txt}' to DECIMAL({precision},{scale})"
            ))
        })?,
        other => {
            return Err(ExecError::TypeError(format!(
                "cannot CAST {} to DECIMAL({precision},{scale})",
                value_type_name(other)
            )));
        }
    };
    let rm = rescale_decimal(m, vs, scale).ok_or_else(|| {
        ExecError::TypeError(format!(
            "DECIMAL overflow casting to DECIMAL({precision},{scale})"
        ))
    })?;
    if decimal_digit_count(rm) > precision {
        return Err(ExecError::TypeError(format!(
            "DECIMAL value {} exceeds precision {precision}",
            format_decimal(rm, scale)
        )));
    }
    Ok(Value::Decimal(rm, scale))
}

#[inline]
fn is_numeric(v: &Value) -> bool {
    matches!(v, Value::Int(_) | Value::Float(_) | Value::Decimal(_, _))
}

#[inline]
pub fn as_f64(v: &Value) -> Option<f64> {
    match v {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        Value::Decimal(m, s) => Some(decimal_to_f64(*m, *s)),
        _ => None,
    }
}

pub fn value_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "NULL",
        Value::Bool(_) => "BOOL",
        Value::Int(_) => "INT",
        Value::Float(_) => "FLOAT",
        Value::Decimal(_, _) => "DECIMAL",
        Value::Text(_) => "TEXT",
        Value::Blob(_) => "BLOB",
        Value::Timestamp(_) => "TIMESTAMP",
        Value::Uuid(_) => "UUID",
        Value::Ip(_) => "IP",
    }
}

pub fn value_to_string(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Decimal(m, s) => format_decimal(*m, *s),
        Value::Text(s) => s.clone(),
        Value::Blob(b) => format!("0x{}", hex_encode(b)),
        Value::Timestamp(ts) => ts.to_string(),
        Value::Uuid(u) => format!(
            "{}-{}-{}-{}-{}",
            hex_encode(&u[0..4]),
            hex_encode(&u[4..6]),
            hex_encode(&u[6..8]),
            hex_encode(&u[8..10]),
            hex_encode(&u[10..16])
        ),
        Value::Ip(ip) => ip.to_string(),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn parse_uuid_bytes(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|&c| c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
