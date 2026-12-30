//! Abstract Syntax Tree definitions for `dinkydb` SQL statements and expressions.

use dinkydb_core::Value;

/// Top-level SQL statement.
#[derive(Debug, Clone, PartialEq)]
pub enum Statement {
    CreateTable(CreateTableStmt),
    CreateVirtualTable(CreateVirtualTableStmt),
    DropTable(DropTableStmt),
    CreateIndex(CreateIndexStmt),
    DropIndex(DropIndexStmt),
    CreateView(CreateViewStmt),
    DropView(DropViewStmt),
    CreateTrigger(CreateTriggerStmt),
    DropTrigger(DropTriggerStmt),
    AlterTable(AlterTableStmt),
    AlterDatabase(AlterDatabaseStmt),
    Insert(InsertStmt),
    Update(UpdateStmt),
    Delete(DeleteStmt),
    Query(Query),
    Begin(BeginStmt),
    Commit,
    Rollback(RollbackStmt),
    Savepoint(String),
    ReleaseSavepoint(String),
    SetConstraints { deferred: bool },
    AttachDatabase { path: Expr, alias: String },
    DetachDatabase { alias: String },
    Vacuum { into: Option<Expr> },
    Analyze { table: Option<String> },
    Explain(Box<Statement>),
}

/// Strict SQL column and cast types aligned with [`dinkydb_core::Value`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    Int,
    Float,
    /// Exact fixed-point decimal `(precision 1..=38, scale 0..=precision)`.
    Decimal(u8, u8),
    Text,
    Blob,
    Bool,
    Timestamp,
    Uuid,
    Ip,
    /// Stored as `Value::Blob` (or `Value::Text` when supplied as JSON text).
    Jsonb,
    /// Fixed-dimension `f32` embedding packed in `Value::Blob` (`dim * 4` little-endian bytes).
    Vector(usize),
}

impl DataType {
    /// Returns the canonical uppercase SQL type name.
    pub fn canonical_name(&self) -> String {
        match self {
            Self::Int => "INT".to_string(),
            Self::Float => "FLOAT".to_string(),
            Self::Decimal(p, s) => format!("DECIMAL({p},{s})"),
            Self::Text => "TEXT".to_string(),
            Self::Blob => "BLOB".to_string(),
            Self::Bool => "BOOL".to_string(),
            Self::Timestamp => "TIMESTAMP".to_string(),
            Self::Uuid => "UUID".to_string(),
            Self::Ip => "IP".to_string(),
            Self::Jsonb => "JSONB".to_string(),
            Self::Vector(dim) => format!("VECTOR({dim})"),
        }
    }

    /// Checks whether a non-null [`Value`] matches this column type strictly.
    pub fn matches_value(&self, value: &Value) -> bool {
        match (self, value) {
            (Self::Int, Value::Int(_))
            | (Self::Float, Value::Float(_))
            | (Self::Decimal(_, _), Value::Decimal(_, _))
            | (Self::Text, Value::Text(_))
            | (Self::Blob, Value::Blob(_))
            | (Self::Bool, Value::Bool(_))
            | (Self::Timestamp, Value::Timestamp(_))
            | (Self::Uuid, Value::Uuid(_))
            | (Self::Ip, Value::Ip(_))
            | (Self::Jsonb, Value::Blob(_))
            | (Self::Jsonb, Value::Text(_)) => true,
            (Self::Vector(dim), Value::Blob(bytes)) => {
                dim.checked_mul(4).is_some_and(|n| bytes.len() == n)
            }
            _ => false,
        }
    }
}

/// Physical storage layout hint on `CREATE TABLE ... USING ROW | COLUMNAR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageLayout {
    Row,
    Columnar,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateTableStmt {
    pub if_not_exists: bool,
    pub temporary: bool,
    pub name: String,
    pub columns: Vec<ColumnDef>,
    pub constraints: Vec<TableConstraint>,
    pub inline_indexes: Vec<InlineIndexDef>,
    pub auto_increment_start: Option<u64>,
    pub strict: bool,
    pub storage: Option<StorageLayout>,
}

/// Inline `KEY`/`INDEX` definition inside a `CREATE TABLE` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineIndexDef {
    pub unique: bool,
    pub name: Option<String>,
    pub columns: Vec<IndexColumn>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct GeneratedColumnSpec {
    pub expr: Expr,
    /// `true` for `STORED` (persisted on write), `false` for `VIRTUAL` (computed on read).
    pub stored: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ColumnDef {
    pub name: String,
    pub data_type: DataType,
    pub primary_key: bool,
    pub auto_increment: bool,
    pub not_null: bool,
    pub unique: bool,
    pub default: Option<Expr>,
    pub check: Option<Expr>,
    pub references: Option<ForeignKeyRef>,
    pub generated: Option<GeneratedColumnSpec>,
    pub collation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateVirtualTableStmt {
    pub if_not_exists: bool,
    pub name: String,
    pub module: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerTiming {
    Before,
    After,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerEvent {
    Insert,
    Update,
    Delete,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateTriggerStmt {
    pub if_not_exists: bool,
    pub name: String,
    pub timing: TriggerTiming,
    pub event: TriggerEvent,
    pub table: String,
    pub for_each_row: bool,
    pub when: Option<Expr>,
    pub body: Vec<Statement>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropTriggerStmt {
    pub if_exists: bool,
    pub name: String,
}

/// Referential action for `FOREIGN KEY ... ON DELETE / ON UPDATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForeignKeyAction {
    #[default]
    Restrict,
    Cascade,
    SetNull,
    NoAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeyRef {
    pub table: String,
    pub column: String,
    pub on_delete: ForeignKeyAction,
    pub on_update: ForeignKeyAction,
    pub deferrable: bool,
    pub initially_deferred: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TableConstraint {
    PrimaryKey {
        name: Option<String>,
        columns: Vec<String>,
    },
    Unique {
        name: Option<String>,
        columns: Vec<String>,
    },
    Check {
        name: Option<String>,
        expr: Expr,
    },
    ForeignKey {
        name: Option<String>,
        columns: Vec<String>,
        references_table: String,
        references_columns: Vec<String>,
        on_delete: ForeignKeyAction,
        on_update: ForeignKeyAction,
        deferrable: bool,
        initially_deferred: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropTableStmt {
    pub if_exists: bool,
    pub name: String,
}

/// Access method selected by optional `USING btree | vamana | bm25` on `CREATE INDEX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IndexMethod {
    #[default]
    BTree,
    Vamana,
    Bm25,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateIndexStmt {
    pub unique: bool,
    pub if_not_exists: bool,
    pub name: String,
    pub table: String,
    pub columns: Vec<IndexColumn>,
    pub using: IndexMethod,
    pub where_clause: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropIndexStmt {
    pub if_exists: bool,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexColumn {
    pub name: String,
    pub order: Option<SortOrder>,
    pub collation: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CreateViewStmt {
    /// True for `CREATE LIVE VIEW` (incrementally maintained Z-set view).
    pub live: bool,
    pub temporary: bool,
    pub if_not_exists: bool,
    pub name: String,
    pub query: Box<Query>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DropViewStmt {
    /// True for `DROP LIVE VIEW`.
    pub live: bool,
    pub if_exists: bool,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AlterDatabaseStmt {
    pub key: String,
    pub value: Expr,
}

/// `ALTER TABLE <table> <action>` statement.
#[derive(Debug, Clone, PartialEq)]
pub struct AlterTableStmt {
    pub table: String,
    pub action: AlterTableAction,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AlterTableAction {
    AddColumn(Box<ColumnDef>),
    DropColumn {
        name: String,
        if_exists: bool,
    },
    RenameTable(String),
    RenameColumn {
        old_name: String,
        new_name: String,
    },
    AlterColumnDefault {
        column: String,
        default: Option<Expr>,
    },
    AddIndex {
        unique: bool,
        if_not_exists: bool,
        name: String,
        columns: Vec<IndexColumn>,
        using: IndexMethod,
    },
    DropIndex {
        name: String,
        if_exists: bool,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct InsertStmt {
    pub ignore: bool,
    pub schema: Option<String>,
    pub table: String,
    pub columns: Vec<String>,
    pub source: InsertSource,
    pub on_conflict: Option<OnConflictClause>,
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum InsertSource {
    Values(Vec<Vec<Expr>>),
    Query(Box<Query>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct OnConflictClause {
    pub target: Vec<String>,
    pub action: ConflictAction,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConflictAction {
    DoNothing,
    DoUpdate {
        assignments: Vec<Assignment>,
        where_clause: Option<Expr>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Assignment {
    pub table: Option<String>,
    pub column: String,
    pub value: Expr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct UpdateStmt {
    pub schema: Option<String>,
    pub table: String,
    pub alias: Option<String>,
    pub joins: Vec<Join>,
    pub assignments: Vec<Assignment>,
    pub where_clause: Option<Expr>,
    pub returning: Vec<SelectItem>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DeleteStmt {
    pub schema: Option<String>,
    pub table: String,
    pub where_clause: Option<Expr>,
    pub order_by: Vec<OrderByExpr>,
    pub limit: Option<Expr>,
    pub returning: Vec<SelectItem>,
}

/// Optional row-level pessimistic locking clause on `SELECT ... FOR UPDATE | SHARE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowLockMode {
    ForUpdate,
    ForUpdateNowait,
    ForUpdateSkipLocked,
    ForShare,
    ForShareNowait,
    ForShareSkipLocked,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub with: Option<WithClause>,
    pub body: SetExpr,
    pub order_by: Vec<OrderByExpr>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
    pub lock_mode: Option<RowLockMode>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WithClause {
    pub recursive: bool,
    pub ctes: Vec<Cte>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cte {
    pub name: String,
    pub columns: Vec<String>,
    pub query: Box<Query>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SetExpr {
    Select(Box<SelectStmt>),
    SetOperation {
        op: SetOperator,
        all: bool,
        left: Box<SetExpr>,
        right: Box<SetExpr>,
    },
    Query(Box<Query>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOperator {
    Union,
    Intersect,
    Except,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SelectStmt {
    pub distinct: bool,
    pub projection: Vec<SelectItem>,
    pub from: Vec<TableWithJoins>,
    pub where_clause: Option<Expr>,
    pub group_by: Vec<Expr>,
    pub having: Option<Expr>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SelectItem {
    Wildcard,
    QualifiedWildcard(String),
    Expr { expr: Expr, alias: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct TableWithJoins {
    pub relation: TableFactor,
    pub joins: Vec<Join>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TableFactor {
    Table {
        schema: Option<String>,
        name: String,
        alias: Option<String>,
    },
    Derived {
        query: Box<Query>,
        alias: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Join {
    pub join_type: JoinType,
    pub relation: TableFactor,
    pub on: Option<Expr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoinType {
    Inner,
    Left,
    Right,
    Full,
    Cross,
}

#[derive(Debug, Clone, PartialEq)]
pub struct OrderByExpr {
    pub expr: Expr,
    pub order: Option<SortOrder>,
    pub nulls: Option<NullsOrder>,
    pub collation: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Asc,
    Desc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NullsOrder {
    First,
    Last,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Literal(Literal),
    Column(ColumnRef),
    Param(ParamRef),
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        left: Box<Expr>,
        op: BinaryOp,
        right: Box<Expr>,
    },
    IsNull {
        expr: Box<Expr>,
        negated: bool,
    },
    InList {
        expr: Box<Expr>,
        list: Vec<Expr>,
        negated: bool,
    },
    InSubquery {
        expr: Box<Expr>,
        subquery: Box<Query>,
        negated: bool,
    },
    Between {
        expr: Box<Expr>,
        low: Box<Expr>,
        high: Box<Expr>,
        negated: bool,
    },
    Like {
        expr: Box<Expr>,
        pattern: Box<Expr>,
        negated: bool,
    },
    Case {
        operand: Option<Box<Expr>>,
        when_clauses: Vec<(Expr, Expr)>,
        else_clause: Option<Box<Expr>>,
    },
    Cast {
        expr: Box<Expr>,
        data_type: DataType,
    },
    FunctionCall {
        name: String,
        distinct: bool,
        args: Vec<FunctionArg>,
        over: Option<WindowSpec>,
    },
    Exists {
        subquery: Box<Query>,
        negated: bool,
    },
    Collate {
        expr: Box<Expr>,
        collation: String,
    },
    Subquery(Box<Query>),
    Nested(Box<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl Literal {
    /// Converts this SQL literal directly into a [`dinkydb_core::Value`].
    pub fn to_value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::Bool(b) => Value::Bool(*b),
            Self::Int(i) => Value::Int(*i),
            Self::Float(f) => Value::Float(*f),
            Self::Text(s) => Value::Text(s.clone()),
            Self::Blob(b) => Value::Blob(b.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnRef {
    pub table: Option<String>,
    pub column: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParamRef {
    /// Anonymous positional placeholder (`?`).
    Positional,
    /// 1-based indexed parameter (`$1` or `?1`).
    Indexed(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Pos,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Or,
    And,
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
    JsonGet,
    JsonGetText,
    JsonContains,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FunctionArg {
    Wildcard,
    Expr(Expr),
}

/// Window frame unit (`ROWS`, `RANGE`, or `GROUPS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowFrameUnits {
    Rows,
    Range,
    Groups,
}

/// Window frame boundary clause.
#[derive(Debug, Clone, PartialEq)]
pub enum WindowFrameBound {
    UnboundedPreceding,
    Preceding(Box<Expr>),
    CurrentRow,
    Following(Box<Expr>),
    UnboundedFollowing,
}

/// Window frame specification (`<units> BETWEEN <start> AND <end>` or `<units> <start>`).
#[derive(Debug, Clone, PartialEq)]
pub struct WindowFrame {
    pub units: WindowFrameUnits,
    pub start: WindowFrameBound,
    pub end: Option<WindowFrameBound>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct WindowSpec {
    pub partition_by: Vec<Expr>,
    pub order_by: Vec<OrderByExpr>,
    pub frame: Option<WindowFrame>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeginStmt {
    pub mode: BeginMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BeginMode {
    Default,
    Si,
    Ssi,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackStmt {
    pub to_savepoint: Option<String>,
}
