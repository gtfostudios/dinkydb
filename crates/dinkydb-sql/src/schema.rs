//! Strict schema catalog and type binder validating SQL statements and rows against
//! [`dinkydb_core::Value`].

use std::collections::BTreeMap;
use std::net::IpAddr;

use dinkydb_core::{decimal_digit_count, parse_decimal_str, rescale_decimal, Value};

use crate::ast::{
    BinaryOp, ColumnDef, CreateTableStmt, CreateViewStmt, DataType, Expr, ForeignKeyAction,
    ForeignKeyRef, FunctionArg, GeneratedColumnSpec, InsertSource, Literal, NullsOrder, SortOrder,
    Statement, StorageLayout, TableConstraint, UnaryOp, WindowFrameBound, WindowFrameUnits,
};
use crate::error::SqlError;

/// Validated schema metadata for a single table column.
#[derive(Debug, Clone, PartialEq)]
pub struct ColumnSchema {
    pub name: String,
    pub data_type: DataType,
    pub primary_key: bool,
    pub auto_increment: bool,
    pub not_null: bool,
    pub unique: bool,
    pub default: Option<Expr>,
    /// Pre-evaluated constant default value when `default` is a literal expression.
    pub default_value: Option<Value>,
    pub check: Option<Expr>,
    pub references: Option<ForeignKeyRef>,
    pub generated: Option<GeneratedColumnSpec>,
    pub collation: Option<String>,
}

/// Validated table schema stored inside [`SchemaCatalog`].
#[derive(Debug, Clone, PartialEq)]
pub struct TableSchema {
    pub name: String,
    pub columns: Vec<ColumnSchema>,
    pub constraints: Vec<TableConstraint>,
    pub strict: bool,
    pub storage: StorageLayout,
}

/// Registered standard or incremental live view metadata.
#[derive(Debug, Clone, PartialEq)]
pub struct ViewSchema {
    pub name: String,
    pub live: bool,
    pub sql_ast: CreateViewStmt,
}

impl TableSchema {
    /// Builds and validates a [`TableSchema`] from a parsed `CREATE TABLE` statement.
    pub fn from_create_table(stmt: &CreateTableStmt) -> Result<Self, SqlError> {
        if stmt.columns.is_empty() {
            return Err(SqlError::Schema(format!(
                "table '{}' must define at least one column",
                stmt.name
            )));
        }

        let mut seen = BTreeMap::new();
        let mut columns = Vec::with_capacity(stmt.columns.len());

        // 1. Validate column definitions, duplicates, vector dimensions, and default values.
        for (idx, col) in stmt.columns.iter().enumerate() {
            let key = col.name.to_ascii_lowercase();
            if seen.insert(key, idx).is_some() {
                return Err(SqlError::Schema(format!(
                    "duplicate column '{}' in table '{}'",
                    col.name, stmt.name
                )));
            }
            if let DataType::Vector(0) = col.data_type {
                return Err(SqlError::Type(format!(
                    "column '{}' VECTOR dimension must be > 0",
                    col.name
                )));
            }

            if col.generated.is_some() && col.default.is_some() {
                return Err(SqlError::Schema(format!(
                    "generated column '{}' in table '{}' cannot also specify DEFAULT",
                    col.name, stmt.name
                )));
            }
            if col.generated.is_some() && col.primary_key {
                return Err(SqlError::Schema(format!(
                    "generated column '{}' in table '{}' cannot be PRIMARY KEY",
                    col.name, stmt.name
                )));
            }

            if col.auto_increment && col.data_type != DataType::Int {
                return Err(SqlError::Type(format!(
                    "AUTO_INCREMENT column '{}' in table '{}' must be an integer type",
                    col.name, stmt.name
                )));
            }

            let not_null = col.not_null || col.primary_key;
            let default_value = match &col.default {
                Some(expr) => {
                    if let Some(val) = eval_const_default(expr) {
                        validate_default_value(
                            &stmt.name,
                            &col.name,
                            col.data_type,
                            not_null,
                            &val,
                        )?;
                        Some(val)
                    } else {
                        None
                    }
                }
                None => None,
            };

            columns.push(ColumnSchema {
                name: col.name.clone(),
                data_type: col.data_type,
                primary_key: col.primary_key,
                auto_increment: col.auto_increment,
                not_null,
                unique: col.unique || col.primary_key,
                default: col.default.clone(),
                default_value,
                check: col.check.clone(),
                references: col.references.clone(),
                generated: col.generated.clone(),
                collation: col.collation.clone(),
            });
        }

        // 2. Apply table-level constraints and verify referenced local columns exist.
        for constraint in &stmt.constraints {
            match constraint {
                TableConstraint::PrimaryKey {
                    columns: pk_cols, ..
                } => {
                    for cname in pk_cols {
                        let idx = *seen.get(&cname.to_ascii_lowercase()).ok_or_else(|| {
                            SqlError::Schema(format!(
                                "PRIMARY KEY references unknown column '{cname}' in table '{}'",
                                stmt.name
                            ))
                        })?;
                        columns[idx].primary_key = true;
                        columns[idx].not_null = true;
                    }
                }
                TableConstraint::Unique {
                    columns: uq_cols, ..
                } => {
                    for cname in uq_cols {
                        if !seen.contains_key(&cname.to_ascii_lowercase()) {
                            return Err(SqlError::Schema(format!(
                                "UNIQUE references unknown column '{cname}' in table '{}'",
                                stmt.name
                            )));
                        }
                    }
                }
                TableConstraint::ForeignKey {
                    columns: fk_cols,
                    references_columns,
                    ..
                } => {
                    if fk_cols.len() != references_columns.len() {
                        return Err(SqlError::Schema(format!(
                            "FOREIGN KEY column count mismatch in table '{}'",
                            stmt.name
                        )));
                    }
                    for cname in fk_cols {
                        if !seen.contains_key(&cname.to_ascii_lowercase()) {
                            return Err(SqlError::Schema(format!(
                                "FOREIGN KEY references unknown column '{cname}' in table '{}'",
                                stmt.name
                            )));
                        }
                    }
                }
                TableConstraint::Check { .. } => {}
            }
        }

        // 3. Validate self-referencing column-level foreign keys immediately.
        for col in &columns {
            if let Some(fk) = &col.references {
                if fk.table.eq_ignore_ascii_case(&stmt.name)
                    && !seen.contains_key(&fk.column.to_ascii_lowercase())
                {
                    return Err(SqlError::Schema(format!(
                        "FOREIGN KEY on '{}.{}' references unknown column '{}.{}'",
                        stmt.name, col.name, fk.table, fk.column
                    )));
                }
            }
        }

        Ok(Self {
            name: stmt.name.clone(),
            columns,
            constraints: stmt.constraints.clone(),
            strict: stmt.strict,
            storage: stmt.storage.unwrap_or(StorageLayout::Row),
        })
    }

    /// Returns the column index for a case-insensitive column name.
    pub fn column_index(&self, name: &str) -> Option<usize> {
        self.columns
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Looks up a column schema by case-insensitive column name.
    pub fn column(&self, name: &str) -> Option<&ColumnSchema> {
        self.column_index(name).map(|i| &self.columns[i])
    }

    /// Validates a single typed [`Value`] against column `col_idx`.
    pub fn validate_value(&self, col_idx: usize, value: &Value) -> Result<(), SqlError> {
        let col = self.columns.get(col_idx).ok_or_else(|| {
            SqlError::Schema(format!(
                "column index {col_idx} out of bounds for table '{}'",
                self.name
            ))
        })?;
        validate_col_value(&self.name, col, self.strict, value)
    }

    /// Validates a full row slice against column arity, `NOT NULL`, and strict types.
    pub fn validate_row(&self, row: &[Value]) -> Result<(), SqlError> {
        if row.len() != self.columns.len() {
            return Err(SqlError::Schema(format!(
                "table '{}' expects {} columns, got {}",
                self.name,
                self.columns.len(),
                row.len()
            )));
        }
        for (col, val) in self.columns.iter().zip(row.iter()) {
            validate_col_value(&self.name, col, self.strict, val)?;
        }
        Ok(())
    }

    /// Maps an `INSERT` column list and value slice into full table order, filling
    /// omitted columns with constant defaults (or `Value::Null`) and validating all rules.
    pub fn bind_insert_row(
        &self,
        target_cols: &[String],
        values: &[Value],
    ) -> Result<Vec<Value>, SqlError> {
        let mut row: Vec<Value> = self
            .columns
            .iter()
            .map(|c| c.default_value.clone().unwrap_or(Value::Null))
            .collect();

        if target_cols.is_empty() {
            let writable_indices: Vec<usize> = self
                .columns
                .iter()
                .enumerate()
                .filter_map(|(i, c)| c.generated.is_none().then_some(i))
                .collect();
            if values.len() != writable_indices.len() {
                return Err(SqlError::Schema(format!(
                    "INSERT into '{}' expects {} values, got {}",
                    self.name,
                    writable_indices.len(),
                    values.len()
                )));
            }
            for (idx, val) in writable_indices.into_iter().zip(values.iter()) {
                row[idx] = val.clone();
            }
        } else {
            if target_cols.len() != values.len() {
                return Err(SqlError::Schema(format!(
                    "INSERT into '{}' lists {} columns but provides {} values",
                    self.name,
                    target_cols.len(),
                    values.len()
                )));
            }
            let mut seen = vec![false; self.columns.len()];
            for (cname, val) in target_cols.iter().zip(values.iter()) {
                let idx = self.column_index(cname).ok_or_else(|| {
                    SqlError::Schema(format!("unknown column '{cname}' in table '{}'", self.name))
                })?;
                if self.columns[idx].generated.is_some() {
                    return Err(SqlError::Schema(format!(
                        "cannot insert into generated column '{cname}' in table '{}'",
                        self.name
                    )));
                }
                if seen[idx] {
                    return Err(SqlError::Schema(format!(
                        "duplicate target column '{cname}' in INSERT into '{}'",
                        self.name
                    )));
                }
                seen[idx] = true;
                row[idx] = val.clone();
            }
        }

        // Validate only non-generated, non-auto_increment NULL columns here;
        // generated & AUTO_INCREMENT values are filled and re-validated by the executor.
        for (col, val) in self.columns.iter().zip(row.iter()) {
            if col.generated.is_some() {
                continue;
            }
            if col.auto_increment && matches!(val, Value::Null) {
                continue;
            }
            validate_col_value(&self.name, col, self.strict, val)?;
        }
        Ok(row)
    }

    /// Validates and builds a [`ColumnSchema`] from a standalone [`ColumnDef`] for `ALTER TABLE ADD COLUMN`.
    pub fn build_added_column(&self, col: &ColumnDef) -> Result<ColumnSchema, SqlError> {
        if self.column(&col.name).is_some() {
            return Err(SqlError::Schema(format!(
                "column '{}' already exists in table '{}'",
                col.name, self.name
            )));
        }
        if let DataType::Vector(0) = col.data_type {
            return Err(SqlError::Type(format!(
                "column '{}' VECTOR dimension must be > 0",
                col.name
            )));
        }
        if col.auto_increment && col.data_type != DataType::Int {
            return Err(SqlError::Type(format!(
                "AUTO_INCREMENT column '{}' in table '{}' must be an integer type",
                col.name, self.name
            )));
        }
        let not_null = col.not_null || col.primary_key;
        let default_value = match &col.default {
            Some(expr) => {
                if let Some(val) = eval_const_default(expr) {
                    validate_default_value(&self.name, &col.name, col.data_type, not_null, &val)?;
                    Some(val)
                } else {
                    None
                }
            }
            None => None,
        };
        Ok(ColumnSchema {
            name: col.name.clone(),
            data_type: col.data_type,
            primary_key: col.primary_key,
            auto_increment: col.auto_increment,
            not_null,
            unique: col.unique || col.primary_key,
            default: col.default.clone(),
            default_value,
            check: col.check.clone(),
            references: col.references.clone(),
            generated: col.generated.clone(),
            collation: col.collation.clone(),
        })
    }

    /// Updates or clears the `DEFAULT` expression on an existing column (`ALTER TABLE ... ALTER COLUMN ...`).
    pub fn set_column_default(
        &mut self,
        column: &str,
        default: Option<Expr>,
    ) -> Result<(), SqlError> {
        let idx = self.column_index(column).ok_or_else(|| {
            SqlError::Schema(format!(
                "column '{column}' does not exist in table '{}'",
                self.name
            ))
        })?;
        if self.columns[idx].generated.is_some() {
            return Err(SqlError::Schema(format!(
                "generated column '{}' in table '{}' cannot have a DEFAULT value",
                self.columns[idx].name, self.name
            )));
        }
        let default_value = match &default {
            Some(expr) => {
                if let Some(val) = eval_const_default(expr) {
                    validate_default_value(
                        &self.name,
                        &self.columns[idx].name,
                        self.columns[idx].data_type,
                        self.columns[idx].not_null,
                        &val,
                    )?;
                    Some(val)
                } else {
                    None
                }
            }
            None => None,
        };
        self.columns[idx].default = default;
        self.columns[idx].default_value = default_value;
        Ok(())
    }

    /// Emits a canonical `dinkydb` `CREATE TABLE` DDL string representing this schema so
    /// `ALTER TABLE` mutations persist cleanly inside `_dinky_catalog`.
    pub fn to_create_table_sql(&self) -> String {
        let mut parts = Vec::with_capacity(self.columns.len() + self.constraints.len());
        let pk_cols_count = self.columns.iter().filter(|c| c.primary_key).count();
        let has_table_pk = self
            .constraints
            .iter()
            .any(|c| matches!(c, TableConstraint::PrimaryKey { .. }));
        for col in &self.columns {
            let mut s = format!(
                "{} {}",
                quote_ident(&col.name),
                col.data_type.canonical_name()
            );
            if col.primary_key && pk_cols_count == 1 && !has_table_pk {
                s.push_str(" PRIMARY KEY");
            }
            if col.auto_increment {
                s.push_str(" AUTO_INCREMENT");
            }
            if col.not_null && !(col.primary_key && pk_cols_count == 1 && !has_table_pk) {
                s.push_str(" NOT NULL");
            }
            if col.unique && !col.primary_key {
                s.push_str(" UNIQUE");
            }
            if let Some(ref coll) = col.collation {
                s.push_str(&format!(" COLLATE {}", quote_ident(coll)));
            }
            if let Some(ref def) = col.default {
                s.push_str(" DEFAULT (");
                s.push_str(&format_expr(def));
                s.push(')');
            }
            if let Some(ref chk) = col.check {
                s.push_str(" CHECK (");
                s.push_str(&format_expr(chk));
                s.push(')');
            }
            if let Some(ref fk) = col.references {
                s.push_str(&format!(
                    " REFERENCES {}({})",
                    quote_ident(&fk.table),
                    quote_ident(&fk.column)
                ));
                append_fk_actions(
                    &mut s,
                    fk.on_delete,
                    fk.on_update,
                    fk.deferrable,
                    fk.initially_deferred,
                );
            }
            if let Some(ref gen) = col.generated {
                let mode = if gen.stored { "STORED" } else { "VIRTUAL" };
                s.push_str(&format!(
                    " GENERATED ALWAYS AS ({}) {mode}",
                    format_expr(&gen.expr)
                ));
            }
            parts.push(s);
        }
        for c in &self.constraints {
            match c {
                TableConstraint::PrimaryKey { name, columns } => {
                    let prefix = name
                        .as_ref()
                        .map(|n| format!("CONSTRAINT {} ", quote_ident(n)))
                        .unwrap_or_default();
                    let cols = columns
                        .iter()
                        .map(|c| quote_ident(c))
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(format!("{prefix}PRIMARY KEY ({cols})"));
                }
                TableConstraint::Unique { name, columns } => {
                    let prefix = name
                        .as_ref()
                        .map(|n| format!("CONSTRAINT {} ", quote_ident(n)))
                        .unwrap_or_default();
                    let cols = columns
                        .iter()
                        .map(|c| quote_ident(c))
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(format!("{prefix}UNIQUE ({cols})"));
                }
                TableConstraint::Check { name, expr } => {
                    let prefix = name
                        .as_ref()
                        .map(|n| format!("CONSTRAINT {} ", quote_ident(n)))
                        .unwrap_or_default();
                    parts.push(format!("{prefix}CHECK ({})", format_expr(expr)));
                }
                TableConstraint::ForeignKey {
                    name,
                    columns,
                    references_table,
                    references_columns,
                    on_delete,
                    on_update,
                    deferrable,
                    initially_deferred,
                } => {
                    let prefix = name
                        .as_ref()
                        .map(|n| format!("CONSTRAINT {} ", quote_ident(n)))
                        .unwrap_or_default();
                    let cols = columns
                        .iter()
                        .map(|c| quote_ident(c))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let rcols = references_columns
                        .iter()
                        .map(|c| quote_ident(c))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let mut s = format!(
                        "{prefix}FOREIGN KEY ({cols}) REFERENCES {}({rcols})",
                        quote_ident(references_table)
                    );
                    append_fk_actions(
                        &mut s,
                        *on_delete,
                        *on_update,
                        *deferrable,
                        *initially_deferred,
                    );
                    parts.push(s);
                }
            }
        }
        let mut sql = format!(
            "CREATE TABLE {} ({})",
            quote_ident(&self.name),
            parts.join(", ")
        );
        if self.strict {
            sql.push_str(" STRICT");
        }
        if self.storage == StorageLayout::Columnar {
            sql.push_str(" USING COLUMNAR");
        }
        sql
    }
}

/// In-memory schema registry tracking tables and standard/live views.
#[derive(Debug, Default, Clone)]
pub struct SchemaCatalog {
    tables: BTreeMap<String, TableSchema>,
    views: BTreeMap<String, ViewSchema>,
}

impl SchemaCatalog {
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a `CREATE TABLE` statement after validating columns, defaults, and known FKs.
    pub fn create_table(&mut self, stmt: &CreateTableStmt) -> Result<(), SqlError> {
        let key = stmt.name.to_ascii_lowercase();
        if self.tables.contains_key(&key) {
            if stmt.if_not_exists {
                return Ok(());
            }
            return Err(SqlError::Schema(format!(
                "table '{}' already exists",
                stmt.name
            )));
        }

        let schema = TableSchema::from_create_table(stmt)?;

        // Cross-check foreign key targets against already-registered tables.
        for col in &schema.columns {
            if let Some(fk) = &col.references {
                if !fk.table.eq_ignore_ascii_case(&schema.name) {
                    if let Some(target) = self.get_table(&fk.table) {
                        if target.column(&fk.column).is_none() {
                            return Err(SqlError::Schema(format!(
                                "FOREIGN KEY on '{}.{}' references unknown column '{}.{}'",
                                schema.name, col.name, fk.table, fk.column
                            )));
                        }
                    }
                }
            }
        }

        self.tables.insert(key, schema);
        Ok(())
    }

    /// Drops a table from the catalog, honoring `IF EXISTS`.
    pub fn drop_table(&mut self, name: &str, if_exists: bool) -> Result<(), SqlError> {
        let key = name.to_ascii_lowercase();
        if self.tables.remove(&key).is_none() && !if_exists {
            return Err(SqlError::Schema(format!("table '{name}' does not exist")));
        }
        Ok(())
    }

    /// Replaces a registered table's schema in-place (used by `ALTER TABLE`).
    pub fn replace_table(&mut self, schema: TableSchema) {
        let key = schema.name.to_ascii_lowercase();
        self.tables.insert(key, schema);
    }

    /// Renames a registered table from `old_name` to `new_name`.
    pub fn rename_table(
        &mut self,
        old_name: &str,
        new_name: &str,
    ) -> Result<TableSchema, SqlError> {
        let old_key = old_name.to_ascii_lowercase();
        let new_key = new_name.to_ascii_lowercase();
        if !self.tables.contains_key(&old_key) {
            return Err(SqlError::Schema(format!(
                "table '{old_name}' does not exist"
            )));
        }
        if old_key != new_key && self.tables.contains_key(&new_key) {
            return Err(SqlError::Schema(format!(
                "table '{new_name}' already exists"
            )));
        }
        let mut schema = self.tables.remove(&old_key).expect("checked contains_key");
        schema.name = new_name.to_string();
        self.tables.insert(new_key, schema.clone());
        Ok(schema)
    }

    /// Registers a standard or `LIVE` view in the catalog.
    pub fn register_view(&mut self, stmt: &CreateViewStmt) -> Result<(), SqlError> {
        let key = stmt.name.to_ascii_lowercase();
        if self.views.contains_key(&key) {
            if stmt.if_not_exists {
                return Ok(());
            }
            return Err(SqlError::Schema(format!(
                "view '{}' already exists",
                stmt.name
            )));
        }
        self.views.insert(
            key,
            ViewSchema {
                name: stmt.name.clone(),
                live: stmt.live,
                sql_ast: stmt.clone(),
            },
        );
        Ok(())
    }

    /// Drops a standard or `LIVE` view from the catalog.
    pub fn drop_view(&mut self, name: &str, live: bool, if_exists: bool) -> Result<(), SqlError> {
        let key = name.to_ascii_lowercase();
        match self.views.get(&key) {
            Some(v) if v.live != live => {
                let kind = if live { "live view" } else { "view" };
                Err(SqlError::Schema(format!("'{name}' is not a {kind}")))
            }
            Some(_) => {
                self.views.remove(&key);
                Ok(())
            }
            None if if_exists => Ok(()),
            None => Err(SqlError::Schema(format!("view '{name}' does not exist"))),
        }
    }

    pub fn get_table(&self, name: &str) -> Option<&TableSchema> {
        self.tables.get(&name.to_ascii_lowercase())
    }

    pub fn get_view(&self, name: &str) -> Option<&ViewSchema> {
        self.views.get(&name.to_ascii_lowercase())
    }

    pub fn table_names(&self) -> Vec<&str> {
        self.tables.values().map(|t| t.name.as_str()).collect()
    }

    pub fn tables(&self) -> impl Iterator<Item = &TableSchema> {
        self.tables.values()
    }

    pub fn view_names(&self) -> Vec<&str> {
        self.views.values().map(|v| v.name.as_str()).collect()
    }

    /// Validates a row against a registered table's strict schema rules.
    pub fn validate_row(&self, table: &str, row: &[Value]) -> Result<(), SqlError> {
        let schema = self
            .get_table(table)
            .ok_or_else(|| SqlError::Schema(format!("table '{table}' does not exist")))?;
        schema.validate_row(row)
    }

    /// Validates statement references and literal row values without mutating the catalog.
    pub fn bind_statement(&self, stmt: &Statement) -> Result<(), SqlError> {
        match stmt {
            Statement::CreateTable(ct) => {
                TableSchema::from_create_table(ct)?;
                Ok(())
            }
            Statement::Insert(ins) => {
                let table = self.get_table(&ins.table).ok_or_else(|| {
                    SqlError::Schema(format!("table '{}' does not exist", ins.table))
                })?;
                if let InsertSource::Values(rows) = &ins.source {
                    for row_exprs in rows {
                        if row_exprs.iter().all(|e| eval_const_default(e).is_some()) {
                            let vals: Vec<Value> = row_exprs
                                .iter()
                                .map(|e| eval_const_default(e).unwrap())
                                .collect();
                            table.bind_insert_row(&ins.columns, &vals)?;
                        } else if !ins.columns.is_empty() && row_exprs.len() != ins.columns.len() {
                            return Err(SqlError::Schema(format!(
                                "INSERT into '{}' lists {} columns but provides {} values",
                                table.name,
                                ins.columns.len(),
                                row_exprs.len()
                            )));
                        }
                    }
                }
                Ok(())
            }
            Statement::Update(upd) => {
                let table = self.get_table(&upd.table).ok_or_else(|| {
                    SqlError::Schema(format!("table '{}' does not exist", upd.table))
                })?;
                for assign in &upd.assignments {
                    let idx = table.column_index(&assign.column).ok_or_else(|| {
                        SqlError::Schema(format!(
                            "unknown column '{}' in table '{}'",
                            assign.column, table.name
                        ))
                    })?;
                    if let Some(val) = eval_const_default(&assign.value) {
                        table.validate_value(idx, &val)?;
                    }
                }
                Ok(())
            }
            Statement::Delete(del) => {
                if self.get_table(&del.table).is_none() {
                    return Err(SqlError::Schema(format!(
                        "table '{}' does not exist",
                        del.table
                    )));
                }
                Ok(())
            }
            Statement::Explain(inner) => self.bind_statement(inner),
            _ => Ok(()),
        }
    }
}

fn eval_const_default(expr: &Expr) -> Option<Value> {
    match expr {
        Expr::Literal(lit) => Some(lit.to_value()),
        Expr::Unary {
            op: UnaryOp::Neg,
            expr,
        } => match expr.as_ref() {
            Expr::Literal(Literal::Int(i)) => i.checked_neg().map(Value::Int),
            Expr::Literal(Literal::Float(f)) => Some(Value::Float(-f)),
            _ => None,
        },
        Expr::Unary {
            op: UnaryOp::Pos,
            expr,
        } => match expr.as_ref() {
            Expr::Literal(Literal::Int(i)) => Some(Value::Int(*i)),
            Expr::Literal(Literal::Float(f)) => Some(Value::Float(*f)),
            _ => None,
        },
        _ => None,
    }
}

fn validate_col_value(
    table: &str,
    col: &ColumnSchema,
    strict: bool,
    value: &Value,
) -> Result<(), SqlError> {
    if matches!(value, Value::Null) {
        if col.not_null {
            return Err(SqlError::Type(format!(
                "NOT NULL constraint failed for '{table}.{}'",
                col.name
            )));
        }
        return Ok(());
    }

    let ok = if strict {
        match (col.data_type, value) {
            (DataType::Decimal(p, s), Value::Decimal(m, vs)) => {
                rescale_decimal(*m, *vs, s).is_some_and(|rm| decimal_digit_count(rm) <= p)
            }
            _ => col.data_type.matches_value(value),
        }
    } else {
        match (col.data_type, value) {
            (DataType::Decimal(p, s), Value::Decimal(m, vs)) => {
                rescale_decimal(*m, *vs, s).is_some_and(|rm| decimal_digit_count(rm) <= p)
            }
            (DataType::Decimal(p, s), Value::Int(i)) => {
                rescale_decimal(*i as i128, 0, s).is_some_and(|rm| decimal_digit_count(rm) <= p)
            }
            (DataType::Decimal(p, s), Value::Float(f)) => {
                f.is_finite()
                    && parse_decimal_str(&format!("{f}"))
                        .and_then(|(m, vs)| rescale_decimal(m, vs, s))
                        .is_some_and(|rm| decimal_digit_count(rm) <= p)
            }
            (DataType::Decimal(p, s), Value::Text(txt)) => parse_decimal_str(txt)
                .and_then(|(m, vs)| rescale_decimal(m, vs, s))
                .is_some_and(|rm| decimal_digit_count(rm) <= p),
            (DataType::Float, Value::Int(_)) | (DataType::Timestamp, Value::Int(_)) => true,
            (DataType::Timestamp, Value::Text(s)) => {
                let t = s.trim();
                t.parse::<i64>().is_ok()
                    || (t.len() >= 10 && t.as_bytes()[4] == b'-' && t.as_bytes()[7] == b'-')
            }
            _ => col.data_type.matches_value(value),
        }
    };

    if !ok {
        return Err(SqlError::Type(format!(
            "type mismatch for '{table}.{}': expected {}, got {}",
            col.name,
            col.data_type.canonical_name(),
            value_type_name(value)
        )));
    }
    Ok(())
}

fn validate_default_value(
    table: &str,
    col_name: &str,
    data_type: DataType,
    not_null: bool,
    value: &Value,
) -> Result<(), SqlError> {
    if matches!(value, Value::Null) {
        if not_null {
            return Err(SqlError::Type(format!(
                "DEFAULT NULL violates NOT NULL for '{table}.{col_name}'"
            )));
        }
        return Ok(());
    }

    let ok = match (data_type, value) {
        (DataType::Float, Value::Int(_)) | (DataType::Timestamp, Value::Int(_)) => true,
        (DataType::Timestamp, Value::Text(s)) => {
            let t = s.trim();
            t.parse::<i64>().is_ok()
                || (t.len() >= 10 && t.as_bytes()[4] == b'-' && t.as_bytes()[7] == b'-')
        }
        (DataType::Int, Value::Text(s)) => s.trim().parse::<i64>().is_ok(),
        (DataType::Float, Value::Text(s)) => s.trim().parse::<f64>().is_ok_and(f64::is_finite),
        (DataType::Bool, Value::Int(i)) => *i == 0 || *i == 1,
        (DataType::Bool, Value::Text(s)) => matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "0" | "1" | "true" | "false" | "t" | "f" | "yes" | "no"
        ),
        (DataType::Decimal(p, s), Value::Decimal(m, vs)) => {
            rescale_decimal(*m, *vs, s).is_some_and(|rm| decimal_digit_count(rm) <= p)
        }
        (DataType::Decimal(p, s), Value::Int(i)) => {
            rescale_decimal(*i as i128, 0, s).is_some_and(|rm| decimal_digit_count(rm) <= p)
        }
        (DataType::Decimal(p, s), Value::Float(f)) => {
            f.is_finite()
                && parse_decimal_str(&format!("{f}"))
                    .and_then(|(m, vs)| rescale_decimal(m, vs, s))
                    .is_some_and(|rm| decimal_digit_count(rm) <= p)
        }
        (DataType::Decimal(p, s), Value::Text(txt)) => parse_decimal_str(txt)
            .and_then(|(m, vs)| rescale_decimal(m, vs, s))
            .is_some_and(|rm| decimal_digit_count(rm) <= p),
        (DataType::Uuid, Value::Text(s)) => is_valid_uuid_str(s),
        (DataType::Ip, Value::Text(s)) => s.parse::<IpAddr>().is_ok(),
        _ => data_type.matches_value(value),
    };

    if !ok {
        return Err(SqlError::Type(format!(
            "invalid DEFAULT value for '{table}.{col_name}' ({}): got {}",
            data_type.canonical_name(),
            value_type_name(value)
        )));
    }
    Ok(())
}

fn is_valid_uuid_str(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() == 32 {
        return bytes.iter().all(u8::is_ascii_hexdigit);
    }
    if bytes.len() == 36 {
        return bytes.iter().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => *b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
    }
    false
}

fn quote_ident(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn append_fk_actions(
    out: &mut String,
    on_delete: ForeignKeyAction,
    on_update: ForeignKeyAction,
    deferrable: bool,
    initially_deferred: bool,
) {
    match on_delete {
        ForeignKeyAction::Cascade => out.push_str(" ON DELETE CASCADE"),
        ForeignKeyAction::SetNull => out.push_str(" ON DELETE SET NULL"),
        ForeignKeyAction::NoAction => out.push_str(" ON DELETE NO ACTION"),
        ForeignKeyAction::Restrict => {}
    }
    match on_update {
        ForeignKeyAction::Cascade => out.push_str(" ON UPDATE CASCADE"),
        ForeignKeyAction::SetNull => out.push_str(" ON UPDATE SET NULL"),
        ForeignKeyAction::NoAction => out.push_str(" ON UPDATE NO ACTION"),
        ForeignKeyAction::Restrict => {}
    }
    if deferrable {
        if initially_deferred {
            out.push_str(" DEFERRABLE INITIALLY DEFERRED");
        } else {
            out.push_str(" DEFERRABLE INITIALLY IMMEDIATE");
        }
    }
}

fn format_expr(expr: &Expr) -> String {
    match expr {
        Expr::Literal(lit) => match lit {
            Literal::Null => "NULL".to_string(),
            Literal::Bool(b) => b.to_string(),
            Literal::Int(i) => i.to_string(),
            Literal::Float(f) => format!("{f:?}"),
            Literal::Text(s) => format!("'{}'", s.replace('\'', "''")),
            Literal::Blob(b) => {
                let mut h = String::with_capacity(b.len() * 2 + 3);
                h.push_str("X'");
                for byte in b {
                    h.push_str(&format!("{byte:02x}"));
                }
                h.push('\'');
                h
            }
        },
        Expr::Column(c) => match &c.table {
            Some(t) => format!("{}.{}", quote_ident(t), quote_ident(&c.column)),
            None => quote_ident(&c.column),
        },
        Expr::Param(p) => match p {
            crate::ast::ParamRef::Positional => "?".to_string(),
            crate::ast::ParamRef::Indexed(i) => format!("${i}"),
        },
        Expr::Unary { op, expr } => match op {
            UnaryOp::Neg => format!("-({})", format_expr(expr)),
            UnaryOp::Pos => format!("+({})", format_expr(expr)),
            UnaryOp::Not => format!("NOT ({})", format_expr(expr)),
        },
        Expr::Binary { left, op, right } => {
            let sym = match op {
                BinaryOp::Or => "OR",
                BinaryOp::And => "AND",
                BinaryOp::Eq => "=",
                BinaryOp::NotEq => "!=",
                BinaryOp::Lt => "<",
                BinaryOp::LtEq => "<=",
                BinaryOp::Gt => ">",
                BinaryOp::GtEq => ">=",
                BinaryOp::Add => "+",
                BinaryOp::Sub => "-",
                BinaryOp::Mul => "*",
                BinaryOp::Div => "/",
                BinaryOp::Mod => "%",
                BinaryOp::Concat => "||",
                BinaryOp::JsonGet => "->",
                BinaryOp::JsonGetText => "->>",
                BinaryOp::JsonContains => "@>",
            };
            format!("({} {sym} {})", format_expr(left), format_expr(right))
        }
        Expr::IsNull { expr, negated } => {
            if *negated {
                format!("({} IS NOT NULL)", format_expr(expr))
            } else {
                format!("({} IS NULL)", format_expr(expr))
            }
        }
        Expr::InList {
            expr,
            list,
            negated,
        } => {
            let not = if *negated { "NOT " } else { "" };
            let items = list.iter().map(format_expr).collect::<Vec<_>>().join(", ");
            format!("({} {not}IN ({items}))", format_expr(expr))
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let not = if *negated { "NOT " } else { "" };
            format!(
                "({} {not}BETWEEN {} AND {})",
                format_expr(expr),
                format_expr(low),
                format_expr(high)
            )
        }
        Expr::Like {
            expr,
            pattern,
            negated,
        } => {
            let not = if *negated { "NOT " } else { "" };
            format!("({} {not}LIKE {})", format_expr(expr), format_expr(pattern))
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            let mut s = String::from("CASE");
            if let Some(op) = operand {
                s.push(' ');
                s.push_str(&format_expr(op));
            }
            for (w, t) in when_clauses {
                s.push_str(&format!(" WHEN {} THEN {}", format_expr(w), format_expr(t)));
            }
            if let Some(el) = else_clause {
                s.push_str(&format!(" ELSE {}", format_expr(el)));
            }
            s.push_str(" END");
            s
        }
        Expr::Cast { expr, data_type } => {
            format!(
                "CAST({} AS {})",
                format_expr(expr),
                data_type.canonical_name()
            )
        }
        Expr::FunctionCall {
            name,
            distinct,
            args,
            over,
        } => {
            let d = if *distinct { "DISTINCT " } else { "" };
            let a = args
                .iter()
                .map(|arg| match arg {
                    FunctionArg::Wildcard => "*".to_string(),
                    FunctionArg::Expr(e) => format_expr(e),
                })
                .collect::<Vec<_>>()
                .join(", ");
            let mut s = format!("{name}({d}{a})");
            if let Some(w) = over {
                let mut parts = Vec::new();
                if !w.partition_by.is_empty() {
                    let pb = w
                        .partition_by
                        .iter()
                        .map(format_expr)
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(format!("PARTITION BY {pb}"));
                }
                if !w.order_by.is_empty() {
                    let ob = w
                        .order_by
                        .iter()
                        .map(|o| {
                            let mut os = format_expr(&o.expr);
                            if let Some(ref coll) = o.collation {
                                os.push_str(&format!(" COLLATE {}", quote_ident(coll)));
                            }
                            match o.order {
                                Some(SortOrder::Asc) => os.push_str(" ASC"),
                                Some(SortOrder::Desc) => os.push_str(" DESC"),
                                None => {}
                            }
                            match o.nulls {
                                Some(NullsOrder::First) => os.push_str(" NULLS FIRST"),
                                Some(NullsOrder::Last) => os.push_str(" NULLS LAST"),
                                None => {}
                            }
                            os
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    parts.push(format!("ORDER BY {ob}"));
                }
                if let Some(ref frame) = w.frame {
                    let units = match frame.units {
                        WindowFrameUnits::Rows => "ROWS",
                        WindowFrameUnits::Range => "RANGE",
                        WindowFrameUnits::Groups => "GROUPS",
                    };
                    let fmt_bound = |b: &WindowFrameBound| match b {
                        WindowFrameBound::UnboundedPreceding => "UNBOUNDED PRECEDING".to_string(),
                        WindowFrameBound::Preceding(e) => format!("{} PRECEDING", format_expr(e)),
                        WindowFrameBound::CurrentRow => "CURRENT ROW".to_string(),
                        WindowFrameBound::Following(e) => format!("{} FOLLOWING", format_expr(e)),
                        WindowFrameBound::UnboundedFollowing => "UNBOUNDED FOLLOWING".to_string(),
                    };
                    match &frame.end {
                        Some(end_b) => parts.push(format!(
                            "{units} BETWEEN {} AND {}",
                            fmt_bound(&frame.start),
                            fmt_bound(end_b)
                        )),
                        None => parts.push(format!("{units} {}", fmt_bound(&frame.start))),
                    }
                }
                s.push_str(&format!(" OVER ({})", parts.join(" ")));
            }
            s
        }
        Expr::Collate { expr, collation } => {
            format!("{} COLLATE {}", format_expr(expr), quote_ident(collation))
        }
        Expr::Nested(inner) => format!("({})", format_expr(inner)),
        // Subqueries are disallowed in DDL DEFAULT/CHECK/GENERATED expressions.
        Expr::InSubquery { .. } | Expr::Exists { .. } | Expr::Subquery(_) => "NULL".to_string(),
    }
}

fn value_type_name(value: &Value) -> &'static str {
    match value {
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
