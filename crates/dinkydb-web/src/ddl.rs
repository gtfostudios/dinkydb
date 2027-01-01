//! Visual DDL SQL preview & generator plus `CREATE TABLE` AST introspection via `dinkydb-sql`.

use dinkydb_client::classify_sql;
use dinkydb_sql::{
    parse_one, ColumnDef, Expr, ForeignKeyAction, ForeignKeyRef, Literal, Statement,
    TableConstraint,
};
use serde::Deserialize;
use serde_json::Value as JsonValue;

use crate::sql_util::{quote_ident, safety_class_str, validate_ident};
use crate::types::{
    ColumnDescribeDto, DdlPreviewDto, ForeignKeyDescribeDto, TableDescribeDto,
    TableIndexDescribeDto, TriggerSummaryDto,
};

const ALLOWED_TYPES: &[&str] = &[
    "INT",
    "INTEGER",
    "BIGINT",
    "FLOAT",
    "DOUBLE",
    "TEXT",
    "VARCHAR",
    "BLOB",
    "BOOL",
    "BOOLEAN",
    "TIMESTAMP",
    "UUID",
    "IP",
    "JSONB",
    "JSON",
];

#[derive(Debug, Deserialize)]
struct ColumnSpec {
    name: String,
    data_type: String,
    #[serde(default)]
    nullable: Option<bool>,
    #[serde(default)]
    not_null: Option<bool>,
    #[serde(default)]
    primary_key: bool,
    #[serde(default)]
    auto_increment: bool,
    #[serde(default)]
    unique: bool,
    #[serde(default)]
    default_value: Option<String>,
    #[serde(default)]
    collation: Option<String>,
    #[serde(default)]
    references: Option<FkColumnSpec>,
}

#[derive(Debug, Deserialize)]
struct FkColumnSpec {
    table: String,
    column: String,
    #[serde(default)]
    on_delete: Option<String>,
    #[serde(default)]
    on_update: Option<String>,
    #[serde(default)]
    deferrable: bool,
}

#[derive(Debug, Deserialize)]
struct TableFkSpec {
    #[serde(default)]
    name: Option<String>,
    column: String,
    ref_table: String,
    ref_column: String,
    #[serde(default)]
    on_delete: Option<String>,
    #[serde(default)]
    on_update: Option<String>,
    #[serde(default)]
    deferrable: bool,
}

#[derive(Debug, Deserialize)]
struct CreateTableSpec {
    #[serde(default)]
    if_not_exists: bool,
    #[serde(default)]
    columns: Vec<ColumnSpec>,
    #[serde(default)]
    foreign_keys: Vec<TableFkSpec>,
    #[serde(default)]
    storage: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AlterTableSpec {
    #[serde(default)]
    actions: Vec<AlterActionSpec>,
    #[serde(default)]
    action: Option<AlterActionSpec>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AlterActionSpec {
    AddColumn {
        column: ColumnSpec,
    },
    DropColumn {
        column: String,
        #[serde(default)]
        if_exists: bool,
    },
    RenameTable {
        new_name: String,
    },
    RenameColumn {
        old_name: String,
        new_name: String,
    },
    AlterColumnDefault {
        column: String,
        default_value: Option<String>,
    },
    AddIndex {
        name: String,
        columns: Vec<String>,
        #[serde(default)]
        unique: bool,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        if_not_exists: bool,
    },
    DropIndex {
        name: String,
        #[serde(default)]
        if_exists: bool,
    },
}

#[derive(Debug, Deserialize)]
struct CreateIndexSpec {
    name: String,
    columns: Vec<String>,
    #[serde(default)]
    unique: bool,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    if_not_exists: bool,
}

#[derive(Debug, Deserialize)]
struct DropIndexSpec {
    name: String,
    #[serde(default)]
    if_exists: bool,
}

#[derive(Debug, Deserialize)]
struct DropTableSpec {
    #[serde(default)]
    if_exists: bool,
}

/// Validates and normalizes a SQL column type string (including `DECIMAL(p,s)` and `VECTOR(dim)`).
pub fn normalize_data_type(raw: &str) -> Result<String, String> {
    let up = raw.trim().to_ascii_uppercase();
    if up.is_empty() {
        return Err("column data_type cannot be empty".into());
    }
    if ALLOWED_TYPES.contains(&up.as_str()) {
        return Ok(up);
    }
    if let Some(inner) = up
        .strip_prefix("DECIMAL(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() == 2 {
            let p: u8 = parts[0]
                .parse()
                .map_err(|_| format!("invalid DECIMAL precision in '{raw}'"))?;
            let s: u8 = parts[1]
                .parse()
                .map_err(|_| format!("invalid DECIMAL scale in '{raw}'"))?;
            if (1..=38).contains(&p) && s <= p {
                return Ok(format!("DECIMAL({p},{s})"));
            }
        }
        return Err(format!("invalid DECIMAL type '{raw}'"));
    }
    if let Some(inner) = up.strip_prefix("VECTOR(").and_then(|s| s.strip_suffix(')')) {
        let dim: usize = inner
            .trim()
            .parse()
            .map_err(|_| format!("invalid VECTOR dimension in '{raw}'"))?;
        if dim > 0 && dim <= 65536 {
            return Ok(format!("VECTOR({dim})"));
        }
        return Err(format!("VECTOR dimension out of range in '{raw}'"));
    }
    if let Some(inner) = up
        .strip_prefix("VARCHAR(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let _len: usize = inner
            .trim()
            .parse()
            .map_err(|_| format!("invalid VARCHAR length in '{raw}'"))?;
        return Ok("TEXT".to_string());
    }
    Err(format!("unsupported column data_type '{raw}'"))
}

fn normalize_fk_action(raw: Option<&str>) -> Result<Option<&'static str>, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match s.to_ascii_uppercase().as_str() {
        "RESTRICT" => Ok(Some("RESTRICT")),
        "CASCADE" => Ok(Some("CASCADE")),
        "SET NULL" | "SET_NULL" => Ok(Some("SET NULL")),
        "NO ACTION" | "NO_ACTION" => Ok(Some("NO ACTION")),
        other => Err(format!("unsupported foreign key action '{other}'")),
    }
}

fn normalize_index_method(raw: Option<&str>) -> Result<&'static str, String> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok("btree");
    };
    match s.to_ascii_lowercase().as_str() {
        "btree" => Ok("btree"),
        "vamana" => Ok("vamana"),
        "bm25" => Ok("bm25"),
        other => Err(format!(
            "unsupported index method '{other}' (expected btree, vamana, or bm25)"
        )),
    }
}

fn format_column_def(col: &ColumnSpec, multi_pk: bool) -> Result<String, String> {
    let ident = quote_ident(&col.name)?;
    let dtype = normalize_data_type(&col.data_type)?;
    let mut parts = vec![ident, dtype];

    let is_not_null = col
        .not_null
        .unwrap_or_else(|| col.nullable.map(|n| !n).unwrap_or(false));
    if col.primary_key && !multi_pk {
        parts.push("PRIMARY KEY".to_string());
        if col.auto_increment {
            parts.push("AUTO_INCREMENT".to_string());
        }
    } else {
        if is_not_null || col.primary_key {
            parts.push("NOT NULL".to_string());
        }
        if col.unique {
            parts.push("UNIQUE".to_string());
        }
    }
    if let Some(ref def) = col.default_value {
        let trimmed = def.trim();
        if !trimmed.is_empty() {
            parts.push(format!("DEFAULT {}", validate_default_expr(trimmed)?));
        }
    }
    if let Some(ref coll) = col.collation {
        let c = validate_ident(coll)?;
        parts.push(format!("COLLATE {c}"));
    }
    if let Some(ref fk) = col.references {
        let rt = quote_ident(&fk.table)?;
        let rc = quote_ident(&fk.column)?;
        let mut clause = format!("REFERENCES {rt}({rc})");
        if let Some(act) = normalize_fk_action(fk.on_delete.as_deref())? {
            clause.push_str(&format!(" ON DELETE {act}"));
        }
        if let Some(act) = normalize_fk_action(fk.on_update.as_deref())? {
            clause.push_str(&format!(" ON UPDATE {act}"));
        }
        if fk.deferrable {
            clause.push_str(" DEFERRABLE INITIALLY DEFERRED");
        }
        parts.push(clause);
    }
    Ok(parts.join(" "))
}

fn validate_default_expr(raw: &str) -> Result<String, String> {
    if raw.contains(';') || raw.contains("--") || raw.contains("/*") {
        return Err("DEFAULT expression contains forbidden tokens".into());
    }
    // Parse inside a synthetic CREATE TABLE to verify valid dinkydb-sql expression syntax.
    let probe = format!("CREATE TABLE __dinky_probe (c TEXT DEFAULT {raw})");
    parse_one(&probe).map_err(|e| format!("invalid DEFAULT expression '{raw}': {e}"))?;
    Ok(raw.to_string())
}

/// Generates validated DDL SQL statements, safety classification, and warnings for the Visual DDL Designer.
pub fn build_ddl_preview(op: &str, table: &str, spec: &JsonValue) -> Result<DdlPreviewDto, String> {
    let tbl = quote_ident(table)?;
    let mut sql = Vec::new();
    let mut warnings = Vec::new();

    match op.trim().to_ascii_lowercase().as_str() {
        "create_table" => {
            let parsed: CreateTableSpec = serde_json::from_value(spec.clone())
                .map_err(|e| format!("invalid create_table spec: {e}"))?;
            if parsed.columns.is_empty() {
                return Err("CREATE TABLE requires at least one column".into());
            }
            let pk_cols: Vec<String> = parsed
                .columns
                .iter()
                .filter(|c| c.primary_key)
                .map(|c| c.name.clone())
                .collect();
            let multi_pk = pk_cols.len() > 1;
            if pk_cols.is_empty() {
                warnings.push(
                    "Table has no PRIMARY KEY; inline row edit in the Data Grid requires a primary key."
                        .into(),
                );
            }
            let mut defs = Vec::new();
            for col in &parsed.columns {
                defs.push(format_column_def(col, multi_pk)?);
            }
            if multi_pk {
                let q_pks: Result<Vec<String>, String> =
                    pk_cols.iter().map(|c| quote_ident(c)).collect();
                defs.push(format!("PRIMARY KEY ({})", q_pks?.join(", ")));
            }
            for fk in &parsed.foreign_keys {
                let c = quote_ident(&fk.column)?;
                let rt = quote_ident(&fk.ref_table)?;
                let rc = quote_ident(&fk.ref_column)?;
                let mut clause = if let Some(ref name) = fk.name {
                    format!(
                        "CONSTRAINT {} FOREIGN KEY ({c}) REFERENCES {rt}({rc})",
                        quote_ident(name)?
                    )
                } else {
                    format!("FOREIGN KEY ({c}) REFERENCES {rt}({rc})")
                };
                if let Some(act) = normalize_fk_action(fk.on_delete.as_deref())? {
                    clause.push_str(&format!(" ON DELETE {act}"));
                }
                if let Some(act) = normalize_fk_action(fk.on_update.as_deref())? {
                    clause.push_str(&format!(" ON UPDATE {act}"));
                }
                if fk.deferrable {
                    clause.push_str(" DEFERRABLE INITIALLY DEFERRED");
                }
                defs.push(clause);
            }
            let ine = if parsed.if_not_exists {
                "IF NOT EXISTS "
            } else {
                ""
            };
            let storage_suffix = match parsed.storage.as_deref().map(str::trim) {
                Some(s) if s.eq_ignore_ascii_case("columnar") => " USING COLUMNAR",
                Some(s) if s.eq_ignore_ascii_case("row") || s.is_empty() => "",
                None => "",
                Some(other) => return Err(format!("unsupported storage layout '{other}'")),
            };
            let stmt = format!(
                "CREATE TABLE {ine}{tbl} (\n  {}\n){storage_suffix}",
                defs.join(",\n  ")
            );
            // Verify generated statement parses cleanly under dinkydb-sql.
            parse_one(&stmt).map_err(|e| format!("generated DDL failed validation: {e}"))?;
            sql.push(stmt);
        }
        "alter_table" => {
            let parsed: AlterTableSpec = serde_json::from_value(spec.clone())
                .map_err(|e| format!("invalid alter_table spec: {e}"))?;
            let mut actions = parsed.actions;
            if let Some(single) = parsed.action {
                actions.push(single);
            }
            if actions.is_empty() {
                return Err("alter_table requires at least one action".into());
            }
            for act in actions {
                match act {
                    AlterActionSpec::AddColumn { column } => {
                        let col_sql = format_column_def(&column, false)?;
                        sql.push(format!("ALTER TABLE {tbl} ADD COLUMN {col_sql}"));
                    }
                    AlterActionSpec::DropColumn { column, if_exists } => {
                        let ie = if if_exists { "IF EXISTS " } else { "" };
                        let col_q = quote_ident(&column)?;
                        warnings.push(format!(
                            "Dropping column '{column}' permanently deletes its data."
                        ));
                        sql.push(format!("ALTER TABLE {tbl} DROP COLUMN {ie}{col_q}"));
                    }
                    AlterActionSpec::RenameTable { new_name } => {
                        let new_q = quote_ident(&new_name)?;
                        sql.push(format!("ALTER TABLE {tbl} RENAME TO {new_q}"));
                    }
                    AlterActionSpec::RenameColumn { old_name, new_name } => {
                        let old_q = quote_ident(&old_name)?;
                        let new_q = quote_ident(&new_name)?;
                        sql.push(format!(
                            "ALTER TABLE {tbl} RENAME COLUMN {old_q} TO {new_q}"
                        ));
                    }
                    AlterActionSpec::AlterColumnDefault {
                        column,
                        default_value,
                    } => {
                        let col_q = quote_ident(&column)?;
                        match default_value.as_deref().map(str::trim) {
                            Some(v) if !v.is_empty() => {
                                let valid = validate_default_expr(v)?;
                                sql.push(format!(
                                    "ALTER TABLE {tbl} ALTER COLUMN {col_q} SET DEFAULT {valid}"
                                ));
                            }
                            _ => {
                                sql.push(format!(
                                    "ALTER TABLE {tbl} ALTER COLUMN {col_q} DROP DEFAULT"
                                ));
                            }
                        }
                    }
                    AlterActionSpec::AddIndex {
                        name,
                        columns,
                        unique,
                        method,
                        if_not_exists,
                    } => {
                        if columns.is_empty() {
                            return Err("add_index requires at least one column".into());
                        }
                        let idx_q = quote_ident(&name)?;
                        let cols_q: Result<Vec<String>, String> =
                            columns.iter().map(|c| quote_ident(c)).collect();
                        let uq = if unique { "UNIQUE " } else { "" };
                        let ine = if if_not_exists { "IF NOT EXISTS " } else { "" };
                        let meth = normalize_index_method(method.as_deref())?;
                        let using = if meth == "btree" {
                            String::new()
                        } else {
                            format!(" USING {meth}")
                        };
                        sql.push(format!(
                            "CREATE {uq}INDEX {ine}{idx_q} ON {tbl}{using} ({})",
                            cols_q?.join(", ")
                        ));
                    }
                    AlterActionSpec::DropIndex { name, if_exists } => {
                        let idx_q = quote_ident(&name)?;
                        let ie = if if_exists { "IF EXISTS " } else { "" };
                        sql.push(format!("DROP INDEX {ie}{idx_q}"));
                    }
                }
            }
        }
        "create_index" => {
            let parsed: CreateIndexSpec = serde_json::from_value(spec.clone())
                .map_err(|e| format!("invalid create_index spec: {e}"))?;
            if parsed.columns.is_empty() {
                return Err("create_index requires at least one column".into());
            }
            let idx_q = quote_ident(&parsed.name)?;
            let cols_q: Result<Vec<String>, String> =
                parsed.columns.iter().map(|c| quote_ident(c)).collect();
            let uq = if parsed.unique { "UNIQUE " } else { "" };
            let ine = if parsed.if_not_exists {
                "IF NOT EXISTS "
            } else {
                ""
            };
            let meth = normalize_index_method(parsed.method.as_deref())?;
            let using = if meth == "btree" {
                String::new()
            } else {
                format!(" USING {meth}")
            };
            let stmt = format!(
                "CREATE {uq}INDEX {ine}{idx_q} ON {tbl}{using} ({})",
                cols_q?.join(", ")
            );
            parse_one(&stmt).map_err(|e| format!("generated CREATE INDEX invalid: {e}"))?;
            sql.push(stmt);
        }
        "drop_index" => {
            let parsed: DropIndexSpec = serde_json::from_value(spec.clone())
                .map_err(|e| format!("invalid drop_index spec: {e}"))?;
            let idx_q = quote_ident(&parsed.name)?;
            let ie = if parsed.if_exists { "IF EXISTS " } else { "" };
            sql.push(format!("DROP INDEX {ie}{idx_q}"));
            warnings.push(format!(
                "Dropping index '{}' may slow queries on '{}'.",
                parsed.name, table
            ));
        }
        "drop_table" => {
            let parsed: DropTableSpec =
                serde_json::from_value(spec.clone()).unwrap_or(DropTableSpec { if_exists: false });
            let ie = if parsed.if_exists { "IF EXISTS " } else { "" };
            sql.push(format!("DROP TABLE {ie}{tbl}"));
            warnings.push(format!(
                "DROP TABLE permanently destroys '{table}' and all of its rows."
            ));
        }
        "truncate_table" => {
            sql.push(format!("DELETE FROM {tbl}"));
            warnings.push(format!(
                "Truncating '{table}' deletes every row in the table."
            ));
        }
        other => {
            return Err(format!("unsupported DDL operation '{other}'"));
        }
    }

    let joined = sql.join(";\n");
    let class = classify_sql(&joined);
    Ok(DdlPreviewDto {
        sql,
        safety_class: safety_class_str(class).to_string(),
        warnings,
    })
}

/// Parses a `CREATE TABLE` SQL statement using `dinkydb_sql::parse_one` to enrich column metadata
/// (exact types, collations, defaults, auto_increment, unique) and extract all foreign keys.
pub fn parse_create_table_into_describe(
    create_sql: &str,
    indexes: Vec<TableIndexDescribeDto>,
    triggers: Vec<TriggerSummaryDto>,
) -> Option<TableDescribeDto> {
    let Statement::CreateTable(ct) = parse_one(create_sql).ok()? else {
        return None;
    };

    let mut table_pk_cols: Vec<String> = Vec::new();
    let mut foreign_keys: Vec<ForeignKeyDescribeDto> = Vec::new();

    for c in &ct.constraints {
        match c {
            TableConstraint::PrimaryKey { columns, .. } => {
                for col in columns {
                    table_pk_cols.push(col.to_ascii_lowercase());
                }
            }
            TableConstraint::ForeignKey {
                name,
                columns,
                references_table,
                references_columns,
                on_delete,
                on_update,
                deferrable,
                ..
            } => {
                for (col, ref_col) in columns.iter().zip(references_columns.iter()) {
                    foreign_keys.push(ForeignKeyDescribeDto {
                        name: name.clone(),
                        column: col.clone(),
                        ref_table: references_table.clone(),
                        ref_column: ref_col.clone(),
                        on_delete: Some(fk_action_str(*on_delete).to_string()),
                        on_update: Some(fk_action_str(*on_update).to_string()),
                        deferrable: Some(*deferrable),
                    });
                }
            }
            _ => {}
        }
    }

    let mut columns = Vec::with_capacity(ct.columns.len());
    for col in &ct.columns {
        if let Some(ref fk) = col.references {
            foreign_keys.push(fk_ref_to_dto(&col.name, fk));
        }
        columns.push(column_def_to_dto(col, &table_pk_cols));
    }

    Some(TableDescribeDto {
        table: ct.name,
        kind: "BASE TABLE".to_string(),
        columns,
        indexes,
        foreign_keys,
        triggers,
        create_sql: Some(create_sql.to_string()),
    })
}

fn column_def_to_dto(col: &ColumnDef, table_pk_cols: &[String]) -> ColumnDescribeDto {
    let is_pk = col.primary_key
        || table_pk_cols
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&col.name));
    ColumnDescribeDto {
        name: col.name.clone(),
        data_type: col.data_type.canonical_name(),
        nullable: !(col.not_null || is_pk),
        primary_key: is_pk,
        auto_increment: col.auto_increment,
        unique: col.unique || is_pk,
        default_value: col.default.as_ref().map(format_default_expr),
        collation: col.collation.clone(),
    }
}

fn fk_ref_to_dto(col_name: &str, fk: &ForeignKeyRef) -> ForeignKeyDescribeDto {
    ForeignKeyDescribeDto {
        name: None,
        column: col_name.to_string(),
        ref_table: fk.table.clone(),
        ref_column: fk.column.clone(),
        on_delete: Some(fk_action_str(fk.on_delete).to_string()),
        on_update: Some(fk_action_str(fk.on_update).to_string()),
        deferrable: Some(fk.deferrable),
    }
}

fn fk_action_str(act: ForeignKeyAction) -> &'static str {
    match act {
        ForeignKeyAction::Restrict => "RESTRICT",
        ForeignKeyAction::Cascade => "CASCADE",
        ForeignKeyAction::SetNull => "SET NULL",
        ForeignKeyAction::NoAction => "NO ACTION",
    }
}

fn format_default_expr(expr: &Expr) -> String {
    match expr {
        Expr::Literal(Literal::Null) => "NULL".to_string(),
        Expr::Literal(Literal::Int(i)) => i.to_string(),
        Expr::Literal(Literal::Float(f)) => f.to_string(),
        Expr::Literal(Literal::Bool(b)) => b.to_string(),
        Expr::Literal(Literal::Text(s)) => format!("'{}'", s.replace('\'', "''")),
        other => format!("{other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn generates_create_table_with_composite_pk_and_fk() {
        let spec = json!({
            "if_not_exists": true,
            "columns": [
                {"name": "tenant_id", "data_type": "INT", "primary_key": true},
                {"name": "user_id", "data_type": "INT", "primary_key": true},
                {"name": "email", "data_type": "TEXT", "nullable": false, "unique": true},
                {"name": "score", "data_type": "DECIMAL(10,2)", "default_value": "0.00"}
            ],
            "foreign_keys": [
                {"column": "tenant_id", "ref_table": "tenants", "ref_column": "id", "on_delete": "CASCADE"}
            ]
        });
        let preview = build_ddl_preview("create_table", "memberships", &spec).unwrap();
        assert_eq!(preview.safety_class, "safe_write");
        assert_eq!(preview.sql.len(), 1);
        let desc = parse_create_table_into_describe(&preview.sql[0], vec![], vec![]).unwrap();
        assert_eq!(desc.table, "memberships");
        assert_eq!(desc.columns.len(), 4);
        assert!(desc.columns[0].primary_key);
        assert!(desc.columns[1].primary_key);
        assert_eq!(desc.foreign_keys.len(), 1);
        assert_eq!(desc.foreign_keys[0].ref_table, "tenants");
        assert_eq!(desc.foreign_keys[0].on_delete.as_deref(), Some("CASCADE"));
    }

    #[test]
    fn generates_drop_and_truncate_as_destructive() {
        let drop = build_ddl_preview("drop_table", "logs", &json!({"if_exists": true})).unwrap();
        assert_eq!(drop.safety_class, "destructive");
        assert_eq!(drop.sql[0], "DROP TABLE IF EXISTS \"logs\"");

        let trunc = build_ddl_preview("truncate_table", "logs", &json!({})).unwrap();
        assert_eq!(trunc.safety_class, "destructive");
        assert_eq!(trunc.sql[0], "DELETE FROM \"logs\"");
    }

    #[test]
    fn generates_alter_and_vamana_index() {
        let idx = build_ddl_preview(
            "create_index",
            "docs",
            &json!({"name": "idx_docs_vec", "columns": ["embedding"], "method": "vamana"}),
        )
        .unwrap();
        assert_eq!(
            idx.sql[0],
            "CREATE INDEX \"idx_docs_vec\" ON \"docs\" USING vamana (\"embedding\")"
        );
    }
}
