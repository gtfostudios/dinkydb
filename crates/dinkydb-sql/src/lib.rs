#![forbid(unsafe_code)]
//! Clean-room, zero-external-parser-dependency SQL lexer, parser, AST, and strict schema binder
//! for `dinkydb`.

pub mod ast;
pub mod error;
pub mod lexer;
pub mod parser;
pub mod schema;

pub use ast::{
    AlterDatabaseStmt, AlterTableAction, AlterTableStmt, Assignment, BeginMode, BeginStmt,
    BinaryOp, ColumnDef, ColumnRef, ConflictAction, CreateIndexStmt, CreateTableStmt,
    CreateTriggerStmt, CreateViewStmt, CreateVirtualTableStmt, Cte, DataType, DeleteStmt,
    DropIndexStmt, DropTableStmt, DropTriggerStmt, DropViewStmt, Expr, ForeignKeyAction,
    ForeignKeyRef, FunctionArg, GeneratedColumnSpec, IndexColumn, IndexMethod, InlineIndexDef,
    InsertSource, InsertStmt, Join, JoinType, Literal, NullsOrder, OnConflictClause, OrderByExpr,
    ParamRef, Query, RollbackStmt, RowLockMode, SelectItem, SelectStmt, SetExpr, SetOperator,
    SortOrder, Statement, StorageLayout, TableConstraint, TableFactor, TableWithJoins,
    TriggerEvent, TriggerTiming, UnaryOp, UpdateStmt, WindowFrame, WindowFrameBound,
    WindowFrameUnits, WindowSpec, WithClause,
};
pub use error::{Span, SqlError};
pub use lexer::{tokenize, Keyword, Token, TokenKind};
pub use parser::{parse_one, parse_sql, parse_sql_with_source};
pub use schema::{ColumnSchema, SchemaCatalog, TableSchema, ViewSchema};
