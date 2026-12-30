//! Recursive-descent statement parser and Pratt expression parser for `dinkydb`.

use crate::ast::*;
use crate::error::{Span, SqlError};
use crate::lexer::{tokenize_with_offsets, Keyword, Token, TokenKind};

/// Parses zero or more semicolon-separated SQL statements together with each statement's
/// exact trimmed source SQL slice (used by persistent catalog storage).
pub fn parse_sql_with_source(input: &str) -> Result<Vec<(Statement, String)>, SqlError> {
    let spanned = tokenize_with_offsets(input)?;
    let mut tokens = Vec::with_capacity(spanned.len());
    let mut offsets = Vec::with_capacity(spanned.len());
    for (tok, start, end) in spanned {
        tokens.push(tok);
        offsets.push((start, end));
    }

    let mut parser = Parser::new(tokens);
    let mut stmts = Vec::new();
    while !parser.at_eof() {
        while parser.eat(&TokenKind::Semicolon) {}
        if parser.at_eof() {
            break;
        }
        let start_tok_idx = parser.pos;
        let stmt = parser.parse_statement()?;
        let end_tok_idx = parser.pos.saturating_sub(1).max(start_tok_idx);
        let start_byte = offsets[start_tok_idx].0;
        let end_byte = offsets[end_tok_idx].1;
        let sql_slice = input
            .get(start_byte..end_byte)
            .unwrap_or("")
            .trim()
            .to_string();
        stmts.push((stmt, sql_slice));
        if !parser.at_eof() {
            parser.expect(&TokenKind::Semicolon, "expected ';' between statements")?;
        }
    }
    Ok(stmts)
}

/// Parses zero or more semicolon-separated SQL statements.
pub fn parse_sql(input: &str) -> Result<Vec<Statement>, SqlError> {
    Ok(parse_sql_with_source(input)?
        .into_iter()
        .map(|(stmt, _)| stmt)
        .collect())
}

/// Parses exactly one SQL statement (with an optional trailing semicolon).
pub fn parse_one(input: &str) -> Result<Statement, SqlError> {
    let mut stmts = parse_sql(input)?;
    match stmts.len() {
        0 => Err(SqlError::parse(Span::new(1, 1), "empty SQL statement")),
        1 => Ok(stmts.remove(0)),
        _ => Err(SqlError::parse(
            Span::new(1, 1),
            format!("expected exactly 1 statement, got {}", stmts.len()),
        )),
    }
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, pos: 0 }
    }

    #[inline]
    fn peek(&self) -> &Token {
        self.tokens
            .get(self.pos)
            .unwrap_or_else(|| self.tokens.last().expect("token stream always has EOF"))
    }

    #[inline]
    fn peek_kind(&self) -> &TokenKind {
        &self.peek().kind
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> &TokenKind {
        self.tokens
            .get(self.pos + offset)
            .map(|t| &t.kind)
            .unwrap_or(&TokenKind::Eof)
    }

    #[inline]
    fn at_eof(&self) -> bool {
        matches!(self.peek_kind(), TokenKind::Eof)
    }

    #[inline]
    fn bump(&mut self) -> Token {
        let tok = self.peek().clone();
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    #[inline]
    fn span(&self) -> Span {
        self.peek().span
    }

    #[inline]
    fn is_kw(&self, kw: Keyword) -> bool {
        matches!(self.peek_kind(), TokenKind::Keyword(k) if *k == kw)
    }

    #[inline]
    fn is_ident_ci(&self, word: &str) -> bool {
        self.peek_kind()
            .as_ident_ci()
            .is_some_and(|s| s.eq_ignore_ascii_case(word))
    }

    #[inline]
    fn is_ident_ci_at(&self, offset: usize, word: &str) -> bool {
        self.peek_at(offset)
            .as_ident_ci()
            .is_some_and(|s| s.eq_ignore_ascii_case(word))
    }

    fn eat_ident_ci(&mut self, word: &str) -> bool {
        if self.is_ident_ci(word) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn eat_kw(&mut self, kw: Keyword) -> bool {
        if self.is_kw(kw) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect_kw(&mut self, kw: Keyword, msg: &str) -> Result<Span, SqlError> {
        if self.is_kw(kw) {
            Ok(self.bump().span)
        } else {
            Err(SqlError::parse(self.span(), msg))
        }
    }

    fn eat(&mut self, kind: &TokenKind) -> bool {
        if self.peek_kind() == kind {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, msg: &str) -> Result<Span, SqlError> {
        if self.peek_kind() == kind {
            Ok(self.bump().span)
        } else {
            Err(SqlError::parse(self.span(), msg))
        }
    }

    fn parse_ident(&mut self) -> Result<String, SqlError> {
        match self.peek_kind() {
            TokenKind::Ident { .. } => {
                if let TokenKind::Ident { name, .. } = self.bump().kind {
                    Ok(name)
                } else {
                    unreachable!()
                }
            }
            TokenKind::Keyword(kw) if kw.is_contextual_ident() => {
                let name = format!("{kw:?}").to_ascii_lowercase();
                self.bump();
                Ok(name)
            }
            _ => Err(SqlError::parse(self.span(), "expected identifier")),
        }
    }

    fn parse_optional_alias(&mut self) -> Result<Option<String>, SqlError> {
        if self.eat_kw(Keyword::As) {
            return Ok(Some(self.parse_ident()?));
        }
        match self.peek_kind() {
            TokenKind::Ident { .. } => Ok(Some(self.parse_ident()?)),
            TokenKind::Keyword(kw) if kw.is_contextual_ident() => Ok(Some(self.parse_ident()?)),
            _ => Ok(None),
        }
    }

    fn parse_comma_list<T>(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<T, SqlError>,
    ) -> Result<Vec<T>, SqlError> {
        let mut items = vec![f(self)?];
        while self.eat(&TokenKind::Comma) {
            items.push(f(self)?);
        }
        Ok(items)
    }

    fn parse_ident_paren_list(&mut self) -> Result<Vec<String>, SqlError> {
        self.expect(&TokenKind::LParen, "expected '('")?;
        let cols = self.parse_comma_list(Self::parse_ident)?;
        self.expect(&TokenKind::RParen, "expected ')'")?;
        Ok(cols)
    }

    // ------------------------------------------------------------------
    // Statements
    // ------------------------------------------------------------------

    fn parse_statement(&mut self) -> Result<Statement, SqlError> {
        match self.peek_kind() {
            TokenKind::Keyword(Keyword::Create) => self.parse_create(),
            TokenKind::Keyword(Keyword::Drop) => self.parse_drop(),
            TokenKind::Keyword(Keyword::Alter) => self.parse_alter(),
            TokenKind::Keyword(Keyword::Insert) => Ok(Statement::Insert(self.parse_insert()?)),
            TokenKind::Keyword(Keyword::Update) => Ok(Statement::Update(self.parse_update()?)),
            TokenKind::Keyword(Keyword::Delete) => Ok(Statement::Delete(self.parse_delete()?)),
            TokenKind::Keyword(Keyword::Select | Keyword::With) | TokenKind::LParen => {
                Ok(Statement::Query(self.parse_query()?))
            }
            TokenKind::Keyword(Keyword::Begin) => Ok(Statement::Begin(self.parse_begin()?)),
            TokenKind::Keyword(Keyword::Commit) => {
                self.bump();
                self.eat_kw(Keyword::Transaction);
                Ok(Statement::Commit)
            }
            TokenKind::Keyword(Keyword::Rollback) => {
                Ok(Statement::Rollback(self.parse_rollback()?))
            }
            TokenKind::Keyword(Keyword::Savepoint) => {
                self.bump();
                Ok(Statement::Savepoint(self.parse_ident()?))
            }
            TokenKind::Keyword(Keyword::Release) => {
                self.bump();
                self.eat_kw(Keyword::Savepoint);
                Ok(Statement::ReleaseSavepoint(self.parse_ident()?))
            }
            TokenKind::Keyword(Keyword::Set) => self.parse_set_constraints(),
            TokenKind::Keyword(Keyword::Explain) => {
                self.bump();
                let inner = self.parse_statement()?;
                Ok(Statement::Explain(Box::new(inner)))
            }
            _ if self.is_ident_ci("attach") => self.parse_attach_database(),
            _ if self.is_ident_ci("detach") => self.parse_detach_database(),
            _ if self.is_ident_ci("vacuum") => {
                self.bump();
                let into = if self.eat_kw(Keyword::Into) {
                    Some(self.parse_expr(BP_PRIMARY)?)
                } else {
                    None
                };
                Ok(Statement::Vacuum { into })
            }
            _ if self.is_ident_ci("analyze") => {
                self.bump();
                let table = match self.peek_kind() {
                    TokenKind::Semicolon | TokenKind::Eof => None,
                    _ => Some(self.parse_ident()?),
                };
                Ok(Statement::Analyze { table })
            }
            _ => Err(SqlError::parse(self.span(), "expected SQL statement")),
        }
    }

    fn parse_if_not_exists(&mut self) -> Result<bool, SqlError> {
        if self.eat_kw(Keyword::If) {
            self.expect_kw(Keyword::Not, "expected NOT after IF")?;
            self.expect_kw(Keyword::Exists, "expected EXISTS after IF NOT")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_if_exists(&mut self) -> Result<bool, SqlError> {
        if self.eat_kw(Keyword::If) {
            self.expect_kw(Keyword::Exists, "expected EXISTS after IF")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn parse_attach_database(&mut self) -> Result<Statement, SqlError> {
        self.bump(); // ATTACH
        self.eat_kw(Keyword::Database);
        let path = self.parse_expr(BP_PRIMARY)?;
        self.expect_kw(Keyword::As, "expected AS after ATTACH path")?;
        let alias = self.parse_ident()?;
        Ok(Statement::AttachDatabase { path, alias })
    }

    fn parse_detach_database(&mut self) -> Result<Statement, SqlError> {
        self.bump(); // DETACH
        self.eat_kw(Keyword::Database);
        let alias = self.parse_ident()?;
        Ok(Statement::DetachDatabase { alias })
    }

    fn parse_schema_qualified_ident(&mut self) -> Result<(Option<String>, String), SqlError> {
        let first = self.parse_ident()?;
        if self.eat(&TokenKind::Dot) {
            let second = self.parse_ident()?;
            Ok((Some(first), second))
        } else {
            Ok((None, first))
        }
    }

    fn parse_ident_or_string(&mut self) -> Result<String, SqlError> {
        if let TokenKind::String(s) = self.peek_kind().clone() {
            self.bump();
            Ok(s)
        } else {
            self.parse_ident()
        }
    }

    fn parse_create(&mut self) -> Result<Statement, SqlError> {
        self.expect_kw(Keyword::Create, "expected CREATE")?;
        let temporary = self.eat_ident_ci("temp") || self.eat_ident_ci("temporary");
        if self.eat_kw(Keyword::Table) {
            return Ok(Statement::CreateTable(self.parse_create_table(temporary)?));
        }
        if self.eat_kw(Keyword::Virtual) {
            self.expect_kw(Keyword::Table, "expected TABLE after VIRTUAL")?;
            return Ok(Statement::CreateVirtualTable(
                self.parse_create_virtual_table()?,
            ));
        }
        if self.eat_kw(Keyword::Trigger) {
            return Ok(Statement::CreateTrigger(self.parse_create_trigger()?));
        }
        if self.eat_kw(Keyword::Unique) {
            self.expect_kw(Keyword::Index, "expected INDEX after UNIQUE")?;
            return Ok(Statement::CreateIndex(self.parse_create_index(true)?));
        }
        if self.eat_kw(Keyword::Index) {
            return Ok(Statement::CreateIndex(self.parse_create_index(false)?));
        }
        if self.eat_kw(Keyword::Live) {
            self.expect_kw(Keyword::View, "expected VIEW after LIVE")?;
            return Ok(Statement::CreateView(
                self.parse_create_view(true, temporary)?,
            ));
        }
        if self.eat_kw(Keyword::View) {
            return Ok(Statement::CreateView(
                self.parse_create_view(false, temporary)?,
            ));
        }
        Err(SqlError::parse(
            self.span(),
            "expected TABLE, VIRTUAL TABLE, TRIGGER, [UNIQUE] INDEX, or [LIVE] VIEW after CREATE",
        ))
    }

    fn parse_create_table(&mut self, temporary: bool) -> Result<CreateTableStmt, SqlError> {
        let if_not_exists = self.parse_if_not_exists()?;
        let name = self.parse_ident()?;
        self.expect(&TokenKind::LParen, "expected '(' after table name")?;

        let mut columns = Vec::new();
        let mut constraints = Vec::new();
        let mut inline_indexes = Vec::new();

        if !self.eat(&TokenKind::RParen) {
            loop {
                if self.is_inline_index_start() {
                    inline_indexes.push(self.parse_inline_index()?);
                } else if self.is_table_constraint_start() {
                    constraints.push(self.parse_table_constraint()?);
                } else {
                    columns.push(self.parse_column_def()?);
                }
                if !self.eat(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "expected ')' after column definitions")?;
        }

        let mut strict = false;
        let mut storage = None;
        let mut auto_increment_start = None;
        loop {
            if self.eat_kw(Keyword::Strict) {
                strict = true;
            } else if self.eat_kw(Keyword::Using) {
                if self.eat_kw(Keyword::Row) {
                    storage = Some(StorageLayout::Row);
                } else if self.eat_kw(Keyword::Columnar) {
                    storage = Some(StorageLayout::Columnar);
                } else {
                    return Err(SqlError::parse(
                        self.span(),
                        "expected ROW or COLUMNAR after USING",
                    ));
                }
            } else if self.eat_ident_ci("engine") {
                self.eat(&TokenKind::Eq);
                let _ = self.parse_ident()?;
            } else if self.eat_kw(Keyword::Default) {
                if self.eat_ident_ci("charset") {
                    self.eat(&TokenKind::Eq);
                    let _ = self.parse_ident()?;
                } else if self.eat_ident_ci("character") {
                    self.eat_kw(Keyword::Set);
                    self.eat(&TokenKind::Eq);
                    let _ = self.parse_ident()?;
                } else if self.eat_ident_ci("collate") {
                    self.eat(&TokenKind::Eq);
                    let _ = self.parse_ident()?;
                } else {
                    return Err(SqlError::parse(
                        self.span(),
                        "expected CHARSET, CHARACTER SET, or COLLATE after DEFAULT",
                    ));
                }
            } else if self.eat_ident_ci("charset") {
                self.eat(&TokenKind::Eq);
                let _ = self.parse_ident()?;
            } else if self.eat_ident_ci("character") {
                self.eat_kw(Keyword::Set);
                self.eat(&TokenKind::Eq);
                let _ = self.parse_ident()?;
            } else if self.eat_ident_ci("collate") {
                self.eat(&TokenKind::Eq);
                let _ = self.parse_ident()?;
            } else if self.eat_ident_ci("comment") {
                self.eat(&TokenKind::Eq);
                self.consume_string_literal("expected string literal after COMMENT")?;
            } else if self.eat_ident_ci("auto_increment") {
                self.eat(&TokenKind::Eq);
                let n =
                    self.parse_positive_usize("AUTO_INCREMENT start must be a positive integer")?;
                auto_increment_start = Some(n as u64);
            } else if self.eat_ident_ci("row_format") {
                self.eat(&TokenKind::Eq);
                let _ = self.parse_ident()?;
            } else {
                break;
            }
        }

        Ok(CreateTableStmt {
            if_not_exists,
            temporary,
            name,
            columns,
            constraints,
            inline_indexes,
            auto_increment_start,
            strict,
            storage,
        })
    }

    fn is_inline_index_start(&self) -> bool {
        let is_index_kw =
            |t: &TokenKind| matches!(t, TokenKind::Keyword(Keyword::Key | Keyword::Index));
        let is_name_tok = |t: &TokenKind| {
            matches!(t, TokenKind::Ident { .. })
                || matches!(t, TokenKind::Keyword(k) if k.is_contextual_ident())
        };
        let is_key_or_index_at = |offset: usize| {
            let next1 = self.peek_at(offset);
            let next2 = self.peek_at(offset + 1);
            next1 == &TokenKind::LParen || (is_name_tok(next1) && next2 == &TokenKind::LParen)
        };
        match self.peek_kind() {
            t if is_index_kw(t) => is_key_or_index_at(1),
            TokenKind::Keyword(Keyword::Unique) if is_index_kw(self.peek_at(1)) => true,
            _ => false,
        }
    }

    fn parse_inline_index(&mut self) -> Result<InlineIndexDef, SqlError> {
        let unique = self.eat_kw(Keyword::Unique);
        if !self.eat_kw(Keyword::Key) {
            self.expect_kw(Keyword::Index, "expected KEY or INDEX")?;
        }
        let name = if self.peek_kind() != &TokenKind::LParen {
            Some(self.parse_ident()?)
        } else {
            None
        };
        let columns = self.parse_index_columns()?;
        Ok(InlineIndexDef {
            unique,
            name,
            columns,
        })
    }

    fn parse_index_columns(&mut self) -> Result<Vec<IndexColumn>, SqlError> {
        self.expect(&TokenKind::LParen, "expected '(' before index columns")?;
        let cols = self.parse_comma_list(|p| {
            let col = p.parse_ident()?;
            // Accept optional prefix index length such as `name(64)`.
            if p.eat(&TokenKind::LParen) {
                let _ = p.parse_positive_usize("expected positive index prefix length")?;
                p.expect(&TokenKind::RParen, "expected ')' after index prefix length")?;
            }
            let collation = if p.eat_ident_ci("collate") {
                Some(p.parse_ident_or_string()?)
            } else {
                None
            };
            let order = if p.eat_kw(Keyword::Asc) {
                Some(SortOrder::Asc)
            } else if p.eat_kw(Keyword::Desc) {
                Some(SortOrder::Desc)
            } else {
                None
            };
            Ok(IndexColumn {
                name: col,
                order,
                collation,
            })
        })?;
        self.expect(&TokenKind::RParen, "expected ')' after index columns")?;
        Ok(cols)
    }

    fn consume_string_literal(&mut self, msg: &str) -> Result<String, SqlError> {
        let span = self.span();
        match self.bump().kind {
            TokenKind::String(s) => Ok(s),
            _ => Err(SqlError::parse(span, msg)),
        }
    }

    fn is_table_constraint_start(&self) -> bool {
        matches!(
            self.peek_kind(),
            TokenKind::Keyword(
                Keyword::Constraint
                    | Keyword::Primary
                    | Keyword::Unique
                    | Keyword::Check
                    | Keyword::Foreign
            )
        )
    }

    fn parse_table_constraint(&mut self) -> Result<TableConstraint, SqlError> {
        let name = if self.eat_kw(Keyword::Constraint) {
            Some(self.parse_ident()?)
        } else {
            None
        };

        if self.eat_kw(Keyword::Primary) {
            self.expect_kw(Keyword::Key, "expected KEY after PRIMARY")?;
            let columns = self.parse_ident_paren_list()?;
            Ok(TableConstraint::PrimaryKey { name, columns })
        } else if self.eat_kw(Keyword::Unique) {
            let _ = self.eat_kw(Keyword::Key) || self.eat_kw(Keyword::Index);
            let idx_name = if name.is_none() && self.peek_kind() != &TokenKind::LParen {
                Some(self.parse_ident()?)
            } else {
                name
            };
            let columns = self.parse_ident_paren_list()?;
            Ok(TableConstraint::Unique {
                name: idx_name,
                columns,
            })
        } else if self.eat_kw(Keyword::Check) {
            self.expect(&TokenKind::LParen, "expected '(' after CHECK")?;
            let expr = self.parse_expr(0)?;
            self.expect(&TokenKind::RParen, "expected ')' after CHECK expression")?;
            Ok(TableConstraint::Check { name, expr })
        } else if self.eat_kw(Keyword::Foreign) {
            self.expect_kw(Keyword::Key, "expected KEY after FOREIGN")?;
            let fk_name = if self.peek_kind() != &TokenKind::LParen {
                Some(self.parse_ident()?)
            } else {
                name
            };
            let columns = self.parse_ident_paren_list()?;
            self.expect_kw(Keyword::References, "expected REFERENCES in FOREIGN KEY")?;
            let references_table = self.parse_ident()?;
            let references_columns = self.parse_ident_paren_list()?;
            let (on_delete, on_update) = self.parse_fk_actions()?;
            let (deferrable, initially_deferred) = self.parse_fk_deferrability()?;
            Ok(TableConstraint::ForeignKey {
                name: fk_name,
                columns,
                references_table,
                references_columns,
                on_delete,
                on_update,
                deferrable,
                initially_deferred,
            })
        } else {
            Err(SqlError::parse(
                self.span(),
                "expected PRIMARY KEY, UNIQUE, CHECK, or FOREIGN KEY constraint",
            ))
        }
    }

    fn parse_fk_actions(&mut self) -> Result<(ForeignKeyAction, ForeignKeyAction), SqlError> {
        let mut on_delete = ForeignKeyAction::Restrict;
        let mut on_update = ForeignKeyAction::Restrict;
        while self.eat_kw(Keyword::On) {
            if self.eat_kw(Keyword::Delete) {
                on_delete = self.parse_fk_action()?;
            } else if self.eat_kw(Keyword::Update) {
                on_update = self.parse_fk_action()?;
            } else {
                return Err(SqlError::parse(
                    self.span(),
                    "expected DELETE or UPDATE after ON in foreign key action",
                ));
            }
        }
        Ok((on_delete, on_update))
    }

    fn parse_fk_action(&mut self) -> Result<ForeignKeyAction, SqlError> {
        if self.eat_ident_ci("cascade") {
            Ok(ForeignKeyAction::Cascade)
        } else if self.eat_ident_ci("restrict") {
            Ok(ForeignKeyAction::Restrict)
        } else if self.eat_kw(Keyword::Set) {
            self.expect_kw(
                Keyword::Null,
                "expected NULL after SET in foreign key action",
            )?;
            Ok(ForeignKeyAction::SetNull)
        } else if self.eat_ident_ci("no") {
            if !self.eat_ident_ci("action") {
                return Err(SqlError::parse(
                    self.span(),
                    "expected ACTION after NO in foreign key action",
                ));
            }
            Ok(ForeignKeyAction::NoAction)
        } else {
            Err(SqlError::parse(
                self.span(),
                "expected CASCADE, SET NULL, RESTRICT, or NO ACTION",
            ))
        }
    }

    fn parse_fk_deferrability(&mut self) -> Result<(bool, bool), SqlError> {
        let mut deferrable = false;
        let mut initially_deferred = false;
        if self.eat_kw(Keyword::Not) {
            if !self.eat_ident_ci("deferrable") {
                return Err(SqlError::parse(
                    self.span(),
                    "expected DEFERRABLE after NOT in foreign key constraint",
                ));
            }
        } else if self.eat_ident_ci("deferrable") {
            deferrable = true;
        }
        if self.eat_ident_ci("initially") {
            if self.eat_ident_ci("deferred") {
                if !deferrable {
                    return Err(SqlError::parse(
                        self.span(),
                        "INITIALLY DEFERRED requires DEFERRABLE",
                    ));
                }
                initially_deferred = true;
            } else if self.eat_ident_ci("immediate") {
                initially_deferred = false;
            } else {
                return Err(SqlError::parse(
                    self.span(),
                    "expected DEFERRED or IMMEDIATE after INITIALLY",
                ));
            }
        }
        Ok((deferrable, initially_deferred))
    }

    fn parse_set_constraints(&mut self) -> Result<Statement, SqlError> {
        self.expect_kw(Keyword::Set, "expected SET")?;
        if !self.eat_ident_ci("constraints") {
            return Err(SqlError::parse(
                self.span(),
                "expected CONSTRAINTS after SET",
            ));
        }
        if !self.eat_kw(Keyword::All) {
            return Err(SqlError::parse(
                self.span(),
                "expected ALL after SET CONSTRAINTS",
            ));
        }
        if self.eat_ident_ci("deferred") {
            Ok(Statement::SetConstraints { deferred: true })
        } else if self.eat_ident_ci("immediate") {
            Ok(Statement::SetConstraints { deferred: false })
        } else {
            Err(SqlError::parse(
                self.span(),
                "expected DEFERRED or IMMEDIATE after SET CONSTRAINTS ALL",
            ))
        }
    }

    fn parse_column_def(&mut self) -> Result<ColumnDef, SqlError> {
        let name = self.parse_ident()?;
        let (data_type, enum_values) = self.parse_data_type_with_enum()?;
        let mut primary_key = false;
        let mut auto_increment = false;
        let mut not_null = false;
        let mut unique = false;
        let mut default = None;
        let mut check = enum_values.map(|vals| Expr::InList {
            expr: Box::new(Expr::Column(ColumnRef {
                table: None,
                column: name.clone(),
            })),
            list: vals
                .into_iter()
                .map(|s| Expr::Literal(Literal::Text(s)))
                .collect(),
            negated: false,
        });
        let mut references = None;
        let mut generated = None;
        let mut collation = None;

        // Parse column constraints and SQL dialect modifiers in any order.
        loop {
            if self.eat_kw(Keyword::Primary) {
                self.expect_kw(Keyword::Key, "expected KEY after PRIMARY")?;
                primary_key = true;
            } else if self.eat_ident_ci("auto_increment") {
                auto_increment = true;
            } else if self.eat_kw(Keyword::Key) {
                primary_key = true;
            } else if self.eat_kw(Keyword::Not) {
                self.expect_kw(Keyword::Null, "expected NULL after NOT")?;
                not_null = true;
            } else if self.eat_kw(Keyword::Null) {
                not_null = false;
            } else if self.eat_kw(Keyword::Unique) {
                self.eat_kw(Keyword::Key);
                unique = true;
            } else if self.eat_kw(Keyword::Default) {
                default = Some(self.parse_default_expr()?);
            } else if self.eat_kw(Keyword::Check) {
                self.expect(&TokenKind::LParen, "expected '(' after CHECK")?;
                let expr = self.parse_expr(0)?;
                self.expect(&TokenKind::RParen, "expected ')' after CHECK expression")?;
                check = Some(match check {
                    Some(prev) => Expr::Binary {
                        left: Box::new(prev),
                        op: BinaryOp::And,
                        right: Box::new(expr),
                    },
                    None => expr,
                });
            } else if self.eat_kw(Keyword::References) {
                let table = self.parse_ident()?;
                self.expect(&TokenKind::LParen, "expected '(' after referenced table")?;
                let column = self.parse_ident()?;
                self.expect(&TokenKind::RParen, "expected ')' after referenced column")?;
                let (on_delete, on_update) = self.parse_fk_actions()?;
                let (deferrable, initially_deferred) = self.parse_fk_deferrability()?;
                references = Some(ForeignKeyRef {
                    table,
                    column,
                    on_delete,
                    on_update,
                    deferrable,
                    initially_deferred,
                });
            } else if self.eat_kw(Keyword::Generated) {
                self.expect_kw(Keyword::Always, "expected ALWAYS after GENERATED")?;
                self.expect_kw(Keyword::As, "expected AS after GENERATED ALWAYS")?;
                self.expect(&TokenKind::LParen, "expected '(' after GENERATED ALWAYS AS")?;
                let expr = self.parse_expr(0)?;
                self.expect(
                    &TokenKind::RParen,
                    "expected ')' after generated column expression",
                )?;
                let stored = if self.eat_kw(Keyword::Stored) {
                    true
                } else {
                    self.eat_kw(Keyword::Virtual);
                    false
                };
                generated = Some(GeneratedColumnSpec { expr, stored });
            } else if self.eat_ident_ci("character") {
                self.expect_kw(Keyword::Set, "expected SET after CHARACTER")?;
                let _ = self.parse_ident()?;
            } else if self.eat_ident_ci("charset") {
                let _ = self.parse_ident()?;
            } else if self.eat_ident_ci("collate") {
                collation = Some(self.parse_ident_or_string()?);
            } else if self.eat_ident_ci("comment") {
                self.consume_string_literal("expected string literal after COMMENT")?;
            } else if self.eat_kw(Keyword::On) {
                // Accept `ON UPDATE CURRENT_TIMESTAMP[()]` column modifier gracefully.
                self.expect_kw(
                    Keyword::Update,
                    "expected UPDATE after ON in column modifier",
                )?;
                let _ = self.parse_expr(BP_PRIMARY)?;
            } else if self.eat_ident_ci("unsigned")
                || self.eat_ident_ci("signed")
                || self.eat_ident_ci("zerofill")
            {
                // Accepted as integer/numeric modifier aliases.
            } else {
                break;
            }
        }

        Ok(ColumnDef {
            name,
            data_type,
            primary_key,
            auto_increment,
            not_null,
            unique,
            default,
            check,
            references,
            generated,
            collation,
        })
    }

    fn parse_default_expr(&mut self) -> Result<Expr, SqlError> {
        if self.eat(&TokenKind::LParen) {
            let expr = self.parse_expr(0)?;
            self.expect(&TokenKind::RParen, "expected ')' after DEFAULT expression")?;
            Ok(expr)
        } else {
            // Bind tightly so adjacent column constraints like `NOT NULL` are not consumed.
            self.parse_expr(BP_PRIMARY)
        }
    }

    fn parse_optional_type_parens(&mut self) -> Result<(), SqlError> {
        if self.eat(&TokenKind::LParen) {
            let _ = self.parse_positive_usize("expected positive integer in type specification")?;
            if self.eat(&TokenKind::Comma) {
                // Accept scale = 0 for DECIMAL(p, 0).
                let span = self.span();
                match self.bump().kind {
                    TokenKind::Int(n) if n >= 0 => {}
                    _ => {
                        return Err(SqlError::parse(
                            span,
                            "expected non-negative scale in type specification",
                        ));
                    }
                }
            }
            self.expect(&TokenKind::RParen, "expected ')' after type parameters")?;
        }
        Ok(())
    }

    fn parse_data_type(&mut self) -> Result<DataType, SqlError> {
        Ok(self.parse_data_type_with_enum()?.0)
    }

    fn parse_data_type_with_enum(&mut self) -> Result<(DataType, Option<Vec<String>>), SqlError> {
        let span = self.span();
        let (dt, enum_vals) = match self.peek_kind().clone() {
            TokenKind::Keyword(Keyword::Int | Keyword::Integer) => {
                self.bump();
                self.parse_optional_type_parens()?;
                (DataType::Int, None)
            }
            TokenKind::Keyword(Keyword::Float | Keyword::Real | Keyword::Double) => {
                self.bump();
                self.eat_ident_ci("precision");
                self.parse_optional_type_parens()?;
                (DataType::Float, None)
            }
            TokenKind::Keyword(Keyword::Text) => {
                self.bump();
                self.parse_optional_type_parens()?;
                (DataType::Text, None)
            }
            TokenKind::Keyword(Keyword::Varchar) => {
                self.bump();
                self.parse_optional_type_parens()?;
                (DataType::Text, None)
            }
            TokenKind::Keyword(Keyword::Blob) => {
                self.bump();
                self.parse_optional_type_parens()?;
                (DataType::Blob, None)
            }
            TokenKind::Keyword(Keyword::Bool | Keyword::Boolean) => {
                self.bump();
                (DataType::Bool, None)
            }
            TokenKind::Keyword(Keyword::Timestamp) => {
                self.bump();
                self.parse_optional_type_parens()?;
                (DataType::Timestamp, None)
            }
            TokenKind::Keyword(Keyword::Uuid) => {
                self.bump();
                (DataType::Uuid, None)
            }
            TokenKind::Keyword(Keyword::Ip) => {
                self.bump();
                (DataType::Ip, None)
            }
            TokenKind::Keyword(Keyword::Jsonb) => {
                self.bump();
                (DataType::Jsonb, None)
            }
            TokenKind::Keyword(Keyword::Vector) => {
                self.bump();
                self.expect(&TokenKind::LParen, "expected '(' after VECTOR")?;
                let dim =
                    self.parse_positive_usize("VECTOR dimension must be a positive integer")?;
                self.expect(&TokenKind::RParen, "expected ')' after VECTOR dimension")?;
                (DataType::Vector(dim), None)
            }
            TokenKind::Ident {
                ref name,
                quoted: false,
            } => {
                let upper = name.to_ascii_uppercase();
                match upper.as_str() {
                    "TINYINT" | "SMALLINT" | "MEDIUMINT" | "BIGINT" => {
                        self.bump();
                        self.parse_optional_type_parens()?;
                        (DataType::Int, None)
                    }
                    "DECIMAL" | "NUMERIC" | "DEC" | "FIXED" => {
                        self.bump();
                        let (precision, scale) = self.parse_decimal_params()?;
                        (DataType::Decimal(precision, scale), None)
                    }
                    "CHAR" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "NVARCHAR" | "NCHAR" => {
                        self.bump();
                        self.parse_optional_type_parens()?;
                        (DataType::Text, None)
                    }
                    "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" | "VARBINARY" | "BINARY" => {
                        self.bump();
                        self.parse_optional_type_parens()?;
                        (DataType::Blob, None)
                    }
                    "DATETIME" | "DATE" => {
                        self.bump();
                        self.parse_optional_type_parens()?;
                        (DataType::Timestamp, None)
                    }
                    "JSON" => {
                        self.bump();
                        (DataType::Jsonb, None)
                    }
                    "ENUM" => {
                        self.bump();
                        self.expect(&TokenKind::LParen, "expected '(' after ENUM")?;
                        let vals = self.parse_comma_list(|p| {
                            p.consume_string_literal("expected string literal in ENUM(...)")
                        })?;
                        self.expect(&TokenKind::RParen, "expected ')' after ENUM values")?;
                        (DataType::Text, Some(vals))
                    }
                    _ => {
                        return Err(SqlError::parse(
                            span,
                            format!("unknown column data type '{name}'"),
                        ));
                    }
                }
            }
            _ => return Err(SqlError::parse(span, "expected column data type")),
        };
        Ok((dt, enum_vals))
    }

    fn parse_decimal_params(&mut self) -> Result<(u8, u8), SqlError> {
        if !self.eat(&TokenKind::LParen) {
            return Ok((18, 4));
        }
        let p_span = self.span();
        let precision = self.parse_positive_usize("expected positive DECIMAL precision")?;
        if !(1..=38).contains(&precision) {
            return Err(SqlError::parse(
                p_span,
                "DECIMAL precision must be between 1 and 38",
            ));
        }
        let scale = if self.eat(&TokenKind::Comma) {
            let s_span = self.span();
            match self.bump().kind {
                TokenKind::Int(n) if n >= 0 && (n as usize) <= precision && n <= 28 => n as usize,
                _ => {
                    return Err(SqlError::parse(
                        s_span,
                        "DECIMAL scale must be between 0 and min(precision, 28)",
                    ));
                }
            }
        } else {
            0
        };
        self.expect(&TokenKind::RParen, "expected ')' after DECIMAL parameters")?;
        Ok((precision as u8, scale as u8))
    }

    fn parse_positive_usize(&mut self, msg: &str) -> Result<usize, SqlError> {
        let span = self.span();
        match self.bump().kind {
            TokenKind::Int(n) if n > 0 => Ok(n as usize),
            _ => Err(SqlError::parse(span, msg)),
        }
    }

    fn parse_index_method(&mut self) -> Result<IndexMethod, SqlError> {
        let span = self.span();
        let method = self.parse_ident()?;
        match method.to_ascii_lowercase().as_str() {
            "btree" => Ok(IndexMethod::BTree),
            "vamana" => Ok(IndexMethod::Vamana),
            "bm25" => Ok(IndexMethod::Bm25),
            _ => Err(SqlError::parse(
                span,
                format!("unsupported index method '{method}' (expected BTREE, VAMANA, or BM25)"),
            )),
        }
    }

    fn parse_create_index(&mut self, unique: bool) -> Result<CreateIndexStmt, SqlError> {
        let if_not_exists = self.parse_if_not_exists()?;
        let name = self.parse_ident()?;
        self.expect_kw(Keyword::On, "expected ON in CREATE INDEX")?;
        let table = self.parse_ident()?;
        // Accept `ON tbl USING method (cols)` or trailing `ON tbl (cols) USING method`.
        let using_before = if self.eat_kw(Keyword::Using) {
            Some(self.parse_index_method()?)
        } else {
            None
        };
        self.expect(&TokenKind::LParen, "expected '(' after index table name")?;
        let columns = self.parse_comma_list(|p| {
            let col = p.parse_ident()?;
            let collation = if p.eat_ident_ci("collate") {
                Some(p.parse_ident_or_string()?)
            } else {
                None
            };
            let order = if p.eat_kw(Keyword::Asc) {
                Some(SortOrder::Asc)
            } else if p.eat_kw(Keyword::Desc) {
                Some(SortOrder::Desc)
            } else {
                None
            };
            Ok(IndexColumn {
                name: col,
                order,
                collation,
            })
        })?;
        self.expect(&TokenKind::RParen, "expected ')' after index columns")?;
        let using = if self.eat_kw(Keyword::Using) {
            if using_before.is_some() {
                return Err(SqlError::parse(
                    self.span(),
                    "duplicate USING clause in CREATE INDEX",
                ));
            }
            self.parse_index_method()?
        } else {
            using_before.unwrap_or(IndexMethod::BTree)
        };
        let where_clause = if self.eat_kw(Keyword::Where) {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        Ok(CreateIndexStmt {
            unique,
            if_not_exists,
            name,
            table,
            columns,
            using,
            where_clause,
        })
    }

    fn parse_create_view(
        &mut self,
        live: bool,
        temporary: bool,
    ) -> Result<CreateViewStmt, SqlError> {
        let if_not_exists = self.parse_if_not_exists()?;
        let name = self.parse_ident()?;
        self.expect_kw(Keyword::As, "expected AS after view name")?;
        let query = self.parse_query()?;
        Ok(CreateViewStmt {
            live,
            temporary,
            if_not_exists,
            name,
            query: Box::new(query),
        })
    }

    fn parse_create_virtual_table(&mut self) -> Result<CreateVirtualTableStmt, SqlError> {
        let if_not_exists = self.parse_if_not_exists()?;
        let name = self.parse_ident()?;
        self.expect_kw(Keyword::Using, "expected USING in CREATE VIRTUAL TABLE")?;
        let module = self.parse_ident()?;
        let args = if self.peek_kind() == &TokenKind::LParen {
            self.parse_ident_paren_list()?
        } else {
            Vec::new()
        };
        Ok(CreateVirtualTableStmt {
            if_not_exists,
            name,
            module,
            args,
        })
    }

    fn parse_create_trigger(&mut self) -> Result<CreateTriggerStmt, SqlError> {
        let if_not_exists = self.parse_if_not_exists()?;
        let name = self.parse_ident()?;
        let timing = if self.eat_kw(Keyword::Before) {
            TriggerTiming::Before
        } else if self.eat_kw(Keyword::After) {
            TriggerTiming::After
        } else {
            return Err(SqlError::parse(
                self.span(),
                "expected BEFORE or AFTER in CREATE TRIGGER",
            ));
        };
        let event = if self.eat_kw(Keyword::Insert) {
            TriggerEvent::Insert
        } else if self.eat_kw(Keyword::Update) {
            TriggerEvent::Update
        } else if self.eat_kw(Keyword::Delete) {
            TriggerEvent::Delete
        } else {
            return Err(SqlError::parse(
                self.span(),
                "expected INSERT, UPDATE, or DELETE in CREATE TRIGGER",
            ));
        };
        self.expect_kw(Keyword::On, "expected ON in CREATE TRIGGER")?;
        let table = self.parse_ident()?;
        let for_each_row = if self.eat_kw(Keyword::For) {
            self.expect_kw(Keyword::Each, "expected EACH after FOR in CREATE TRIGGER")?;
            self.expect_kw(
                Keyword::Row,
                "expected ROW after FOR EACH in CREATE TRIGGER",
            )?;
            true
        } else {
            false
        };
        let when = if self.eat_kw(Keyword::When) {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        self.expect_kw(Keyword::Begin, "expected BEGIN to start trigger body")?;
        let mut body = Vec::new();
        while !self.eat_kw(Keyword::End) {
            if self.at_eof() {
                return Err(SqlError::parse(
                    self.span(),
                    "expected END to close trigger body",
                ));
            }
            let stmt = self.parse_statement()?;
            self.expect(
                &TokenKind::Semicolon,
                "expected ';' after trigger statement",
            )?;
            body.push(stmt);
            while self.eat(&TokenKind::Semicolon) {}
        }
        if body.is_empty() {
            return Err(SqlError::parse(
                self.span(),
                "trigger body must contain at least one statement",
            ));
        }
        Ok(CreateTriggerStmt {
            if_not_exists,
            name,
            timing,
            event,
            table,
            for_each_row,
            when,
            body,
        })
    }

    fn parse_drop(&mut self) -> Result<Statement, SqlError> {
        self.expect_kw(Keyword::Drop, "expected DROP")?;
        if self.eat_kw(Keyword::Table) {
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_ident()?;
            return Ok(Statement::DropTable(DropTableStmt { if_exists, name }));
        }
        if self.eat_kw(Keyword::Index) {
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_ident()?;
            return Ok(Statement::DropIndex(DropIndexStmt { if_exists, name }));
        }
        if self.eat_kw(Keyword::Trigger) {
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_ident()?;
            return Ok(Statement::DropTrigger(DropTriggerStmt { if_exists, name }));
        }
        if self.eat_kw(Keyword::Live) {
            self.expect_kw(Keyword::View, "expected VIEW after LIVE")?;
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_ident()?;
            return Ok(Statement::DropView(DropViewStmt {
                live: true,
                if_exists,
                name,
            }));
        }
        if self.eat_kw(Keyword::View) {
            let if_exists = self.parse_if_exists()?;
            let name = self.parse_ident()?;
            return Ok(Statement::DropView(DropViewStmt {
                live: false,
                if_exists,
                name,
            }));
        }
        Err(SqlError::parse(
            self.span(),
            "expected TABLE, INDEX, TRIGGER, or [LIVE] VIEW after DROP",
        ))
    }

    fn parse_alter(&mut self) -> Result<Statement, SqlError> {
        self.expect_kw(Keyword::Alter, "expected ALTER")?;
        if self.eat_kw(Keyword::Database) {
            self.expect_kw(Keyword::Set, "expected SET after ALTER DATABASE")?;
            let mut key = self.parse_ident()?;
            while self.eat(&TokenKind::Dot) {
                key.push('.');
                key.push_str(&self.parse_ident()?);
            }
            self.expect(&TokenKind::Eq, "expected '=' in ALTER DATABASE SET")?;
            let value = self.parse_expr(0)?;
            return Ok(Statement::AlterDatabase(AlterDatabaseStmt { key, value }));
        }
        if self.eat_kw(Keyword::Table) {
            return Ok(Statement::AlterTable(self.parse_alter_table()?));
        }
        Err(SqlError::parse(
            self.span(),
            "expected TABLE or DATABASE after ALTER",
        ))
    }

    fn parse_alter_table(&mut self) -> Result<AlterTableStmt, SqlError> {
        let table = self.parse_ident()?;
        let action = if self.eat_ident_ci("add") {
            let unique = self.eat_kw(Keyword::Unique);
            if self.eat_kw(Keyword::Index) || self.eat_kw(Keyword::Key) {
                let if_not_exists = self.parse_if_not_exists()?;
                let name = self.parse_ident()?;
                let columns = self.parse_index_columns()?;
                let using = if self.eat_kw(Keyword::Using) {
                    self.parse_index_method()?
                } else {
                    IndexMethod::BTree
                };
                AlterTableAction::AddIndex {
                    unique,
                    if_not_exists,
                    name,
                    columns,
                    using,
                }
            } else if unique {
                return Err(SqlError::parse(
                    self.span(),
                    "expected INDEX or KEY after ADD UNIQUE",
                ));
            } else {
                self.eat_ident_ci("column");
                let col_def = self.parse_column_def()?;
                AlterTableAction::AddColumn(Box::new(col_def))
            }
        } else if self.eat_kw(Keyword::Drop) {
            if self.eat_kw(Keyword::Index) || self.eat_kw(Keyword::Key) {
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_ident()?;
                AlterTableAction::DropIndex { name, if_exists }
            } else {
                self.eat_ident_ci("column");
                let if_exists = self.parse_if_exists()?;
                let name = self.parse_ident()?;
                AlterTableAction::DropColumn { name, if_exists }
            }
        } else if self.eat_ident_ci("rename") {
            if self.eat_ident_ci("column") {
                let old_name = self.parse_ident()?;
                self.expect_kw(Keyword::To, "expected TO in RENAME COLUMN")?;
                let new_name = self.parse_ident()?;
                AlterTableAction::RenameColumn { old_name, new_name }
            } else {
                let _ = self.eat_kw(Keyword::To) || self.eat_kw(Keyword::As);
                let new_name = self.parse_ident()?;
                AlterTableAction::RenameTable(new_name)
            }
        } else if self.eat_kw(Keyword::Alter) {
            self.eat_ident_ci("column");
            let column = self.parse_ident()?;
            if self.eat_kw(Keyword::Set) {
                self.expect_kw(Keyword::Default, "expected DEFAULT after ALTER COLUMN SET")?;
                let def = self.parse_default_expr()?;
                AlterTableAction::AlterColumnDefault {
                    column,
                    default: Some(def),
                }
            } else if self.eat_kw(Keyword::Drop) {
                self.expect_kw(Keyword::Default, "expected DEFAULT after ALTER COLUMN DROP")?;
                AlterTableAction::AlterColumnDefault {
                    column,
                    default: None,
                }
            } else {
                return Err(SqlError::parse(
                    self.span(),
                    "expected SET DEFAULT or DROP DEFAULT after ALTER COLUMN",
                ));
            }
        } else {
            return Err(SqlError::parse(
                self.span(),
                "expected ADD, DROP, RENAME, or ALTER COLUMN action in ALTER TABLE",
            ));
        };
        Ok(AlterTableStmt { table, action })
    }

    // ------------------------------------------------------------------
    // DML
    // ------------------------------------------------------------------

    fn parse_insert(&mut self) -> Result<InsertStmt, SqlError> {
        self.expect_kw(Keyword::Insert, "expected INSERT")?;
        let ignore = self.eat_ident_ci("ignore");
        self.eat_kw(Keyword::Into);
        let (schema, table) = self.parse_schema_qualified_ident()?;

        let columns = if self.peek_kind() == &TokenKind::LParen
            && !matches!(
                self.peek_at(1),
                TokenKind::Keyword(Keyword::Select | Keyword::With)
            ) {
            self.parse_ident_paren_list()?
        } else {
            Vec::new()
        };

        let source = if self.eat_kw(Keyword::Values) {
            let rows = self.parse_comma_list(|p| {
                p.expect(&TokenKind::LParen, "expected '(' for VALUES row")?;
                let exprs = p.parse_comma_list(|q| q.parse_expr(0))?;
                p.expect(&TokenKind::RParen, "expected ')' after VALUES row")?;
                Ok(exprs)
            })?;
            InsertSource::Values(rows)
        } else if matches!(
            self.peek_kind(),
            TokenKind::Keyword(Keyword::Select | Keyword::With) | TokenKind::LParen
        ) {
            InsertSource::Query(Box::new(self.parse_query()?))
        } else {
            return Err(SqlError::parse(
                self.span(),
                "expected VALUES or SELECT in INSERT statement",
            ));
        };

        let on_conflict = if self.eat_kw(Keyword::On) {
            if self.eat_ident_ci("duplicate") {
                self.expect_kw(Keyword::Key, "expected KEY after ON DUPLICATE")?;
                self.expect_kw(Keyword::Update, "expected UPDATE after ON DUPLICATE KEY")?;
                let mut assignments = self.parse_assignments()?;
                for a in &mut assignments {
                    rewrite_values_to_excluded(&mut a.value);
                    qualify_unqualified_cols(&mut a.value, &table);
                }
                Some(OnConflictClause {
                    target: Vec::new(),
                    action: ConflictAction::DoUpdate {
                        assignments,
                        where_clause: None,
                    },
                })
            } else {
                self.expect_kw(
                    Keyword::Conflict,
                    "expected CONFLICT or DUPLICATE KEY after ON",
                )?;
                let target = if self.peek_kind() == &TokenKind::LParen {
                    self.parse_ident_paren_list()?
                } else {
                    Vec::new()
                };
                self.expect_kw(Keyword::Do, "expected DO in ON CONFLICT clause")?;
                let action = if self.eat_kw(Keyword::Nothing) {
                    ConflictAction::DoNothing
                } else if self.eat_kw(Keyword::Update) {
                    self.expect_kw(Keyword::Set, "expected SET after DO UPDATE")?;
                    let assignments = self.parse_assignments()?;
                    let where_clause = if self.eat_kw(Keyword::Where) {
                        Some(self.parse_expr(0)?)
                    } else {
                        None
                    };
                    ConflictAction::DoUpdate {
                        assignments,
                        where_clause,
                    }
                } else {
                    return Err(SqlError::parse(
                        self.span(),
                        "expected NOTHING or UPDATE after ON CONFLICT DO",
                    ));
                };
                Some(OnConflictClause { target, action })
            }
        } else {
            None
        };

        let returning = self.parse_optional_returning()?;

        Ok(InsertStmt {
            ignore,
            schema,
            table,
            columns,
            source,
            on_conflict,
            returning,
        })
    }

    fn parse_assignments(&mut self) -> Result<Vec<Assignment>, SqlError> {
        self.parse_comma_list(|p| {
            let first = p.parse_ident()?;
            let (table, column) = if p.eat(&TokenKind::Dot) {
                (Some(first), p.parse_ident()?)
            } else {
                (None, first)
            };
            p.expect(&TokenKind::Eq, "expected '=' in assignment")?;
            let value = p.parse_expr(0)?;
            Ok(Assignment {
                table,
                column,
                value,
            })
        })
    }

    fn parse_optional_returning(&mut self) -> Result<Vec<SelectItem>, SqlError> {
        if self.eat_kw(Keyword::Returning) {
            self.parse_comma_list(Self::parse_select_item)
        } else {
            Ok(Vec::new())
        }
    }

    fn parse_update(&mut self) -> Result<UpdateStmt, SqlError> {
        self.expect_kw(Keyword::Update, "expected UPDATE")?;
        let (schema, table) = self.parse_schema_qualified_ident()?;
        let alias = self.parse_optional_alias()?;
        let joins = self.parse_joins()?;
        self.expect_kw(Keyword::Set, "expected SET in UPDATE statement")?;
        let assignments = self.parse_assignments()?;
        let where_clause = if self.eat_kw(Keyword::Where) {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        let returning = self.parse_optional_returning()?;
        Ok(UpdateStmt {
            schema,
            table,
            alias,
            joins,
            assignments,
            where_clause,
            returning,
        })
    }

    fn parse_delete(&mut self) -> Result<DeleteStmt, SqlError> {
        self.expect_kw(Keyword::Delete, "expected DELETE")?;
        self.expect_kw(Keyword::From, "expected FROM after DELETE")?;
        let (schema, table) = self.parse_schema_qualified_ident()?;
        let where_clause = if self.eat_kw(Keyword::Where) {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        let order_by = if self.eat_kw(Keyword::Order) {
            self.expect_kw(Keyword::By, "expected BY after ORDER")?;
            self.parse_order_by_list()?
        } else {
            Vec::new()
        };
        let limit = if self.eat_kw(Keyword::Limit) {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        let returning = self.parse_optional_returning()?;
        Ok(DeleteStmt {
            schema,
            table,
            where_clause,
            order_by,
            limit,
            returning,
        })
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    fn parse_query(&mut self) -> Result<Query, SqlError> {
        let with = if self.is_kw(Keyword::With) {
            Some(self.parse_with_clause()?)
        } else {
            None
        };
        let body = self.parse_set_expr()?;
        let order_by = if self.eat_kw(Keyword::Order) {
            self.expect_kw(Keyword::By, "expected BY after ORDER")?;
            self.parse_order_by_list()?
        } else {
            Vec::new()
        };
        // Support both `LIMIT count [OFFSET offset]` and `LIMIT offset, count`.
        let (limit, mut offset) = if self.eat_kw(Keyword::Limit) {
            let first = self.parse_expr(0)?;
            if self.eat(&TokenKind::Comma) {
                let count = self.parse_expr(0)?;
                (Some(count), Some(first))
            } else {
                (Some(first), None)
            }
        } else {
            (None, None)
        };
        if self.eat_kw(Keyword::Offset) {
            offset = Some(self.parse_expr(0)?);
        }
        let lock_mode = self.parse_optional_row_lock_mode()?;
        Ok(Query {
            with,
            body,
            order_by,
            limit,
            offset,
            lock_mode,
        })
    }

    fn parse_optional_row_lock_mode(&mut self) -> Result<Option<RowLockMode>, SqlError> {
        if !self.eat_kw(Keyword::For) {
            return Ok(None);
        }
        let is_update = if self.eat_kw(Keyword::Update) {
            true
        } else if self.eat_ident_ci("share") {
            false
        } else {
            return Err(SqlError::parse(
                self.span(),
                "expected UPDATE or SHARE after FOR",
            ));
        };
        let mode = if self.eat_ident_ci("nowait") {
            if is_update {
                RowLockMode::ForUpdateNowait
            } else {
                RowLockMode::ForShareNowait
            }
        } else if self.eat_ident_ci("skip") {
            if !self.eat_ident_ci("locked") {
                return Err(SqlError::parse(self.span(), "expected LOCKED after SKIP"));
            }
            if is_update {
                RowLockMode::ForUpdateSkipLocked
            } else {
                RowLockMode::ForShareSkipLocked
            }
        } else if is_update {
            RowLockMode::ForUpdate
        } else {
            RowLockMode::ForShare
        };
        Ok(Some(mode))
    }

    fn parse_with_clause(&mut self) -> Result<WithClause, SqlError> {
        self.expect_kw(Keyword::With, "expected WITH")?;
        let recursive = self.eat_kw(Keyword::Recursive);
        let ctes = self.parse_comma_list(|p| {
            let name = p.parse_ident()?;
            let columns = if p.peek_kind() == &TokenKind::LParen {
                p.parse_ident_paren_list()?
            } else {
                Vec::new()
            };
            p.expect_kw(Keyword::As, "expected AS after CTE name")?;
            p.expect(&TokenKind::LParen, "expected '(' before CTE query")?;
            let query = p.parse_query()?;
            p.expect(&TokenKind::RParen, "expected ')' after CTE query")?;
            Ok(Cte {
                name,
                columns,
                query: Box::new(query),
            })
        })?;
        Ok(WithClause { recursive, ctes })
    }

    fn parse_set_expr(&mut self) -> Result<SetExpr, SqlError> {
        // UNION / EXCEPT bind looser than INTERSECT (standard SQL precedence).
        let mut left = self.parse_intersect_expr()?;
        loop {
            let op = if self.eat_kw(Keyword::Union) {
                SetOperator::Union
            } else if self.eat_kw(Keyword::Except) {
                SetOperator::Except
            } else {
                break;
            };
            let all = self.eat_kw(Keyword::All);
            let right = self.parse_intersect_expr()?;
            left = SetExpr::SetOperation {
                op,
                all,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_intersect_expr(&mut self) -> Result<SetExpr, SqlError> {
        let mut left = self.parse_query_primary()?;
        while self.eat_kw(Keyword::Intersect) {
            let all = self.eat_kw(Keyword::All);
            let right = self.parse_query_primary()?;
            left = SetExpr::SetOperation {
                op: SetOperator::Intersect,
                all,
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_query_primary(&mut self) -> Result<SetExpr, SqlError> {
        if self.eat(&TokenKind::LParen) {
            let q = self.parse_query()?;
            self.expect(&TokenKind::RParen, "expected ')' after parenthesized query")?;
            Ok(SetExpr::Query(Box::new(q)))
        } else {
            Ok(SetExpr::Select(Box::new(self.parse_select()?)))
        }
    }

    fn parse_select(&mut self) -> Result<SelectStmt, SqlError> {
        self.expect_kw(Keyword::Select, "expected SELECT")?;
        let distinct = if self.eat_kw(Keyword::Distinct) {
            true
        } else {
            self.eat_kw(Keyword::All);
            false
        };
        let projection = self.parse_comma_list(Self::parse_select_item)?;
        let from = if self.eat_kw(Keyword::From) {
            self.parse_comma_list(Self::parse_table_with_joins)?
        } else {
            Vec::new()
        };
        let where_clause = if self.eat_kw(Keyword::Where) {
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        let group_by = if self.eat_kw(Keyword::Group) {
            self.expect_kw(Keyword::By, "expected BY after GROUP")?;
            self.parse_comma_list(|p| p.parse_expr(0))?
        } else {
            Vec::new()
        };
        let having = if self.eat_kw(Keyword::Having) {
            Some(self.parse_expr(0)?)
        } else {
            None
        };

        Ok(SelectStmt {
            distinct,
            projection,
            from,
            where_clause,
            group_by,
            having,
        })
    }

    fn parse_select_item(&mut self) -> Result<SelectItem, SqlError> {
        if self.eat(&TokenKind::Star) {
            return Ok(SelectItem::Wildcard);
        }
        // Check `table.*` before parsing as a generic expression.
        if self.peek_at(1) == &TokenKind::Dot && self.peek_at(2) == &TokenKind::Star {
            let tbl = self.parse_ident()?;
            self.bump(); // '.'
            self.bump(); // '*'
            return Ok(SelectItem::QualifiedWildcard(tbl));
        }
        let expr = self.parse_expr(0)?;
        let alias = self.parse_optional_alias()?;
        Ok(SelectItem::Expr { expr, alias })
    }

    fn parse_table_with_joins(&mut self) -> Result<TableWithJoins, SqlError> {
        let relation = self.parse_table_factor()?;
        let joins = self.parse_joins()?;
        Ok(TableWithJoins { relation, joins })
    }

    fn parse_joins(&mut self) -> Result<Vec<Join>, SqlError> {
        let mut joins = Vec::new();
        loop {
            let join_type = if self.eat_kw(Keyword::Inner) {
                self.expect_kw(Keyword::Join, "expected JOIN after INNER")?;
                JoinType::Inner
            } else if self.eat_kw(Keyword::Left) {
                self.eat_kw(Keyword::Outer);
                self.expect_kw(Keyword::Join, "expected JOIN after LEFT")?;
                JoinType::Left
            } else if self.eat_kw(Keyword::Right) {
                self.eat_kw(Keyword::Outer);
                self.expect_kw(Keyword::Join, "expected JOIN after RIGHT")?;
                JoinType::Right
            } else if self.eat_kw(Keyword::Full) {
                self.eat_kw(Keyword::Outer);
                self.expect_kw(Keyword::Join, "expected JOIN after FULL")?;
                JoinType::Full
            } else if self.eat_kw(Keyword::Cross) {
                self.expect_kw(Keyword::Join, "expected JOIN after CROSS")?;
                JoinType::Cross
            } else if self.eat_kw(Keyword::Join) {
                JoinType::Inner
            } else {
                break;
            };
            let right = self.parse_table_factor()?;
            let on = if self.eat_kw(Keyword::On) {
                Some(self.parse_expr(0)?)
            } else {
                None
            };
            joins.push(Join {
                join_type,
                relation: right,
                on,
            });
        }
        Ok(joins)
    }

    fn parse_table_factor(&mut self) -> Result<TableFactor, SqlError> {
        if self.eat(&TokenKind::LParen) {
            let query = self.parse_query()?;
            self.expect(&TokenKind::RParen, "expected ')' after subquery in FROM")?;
            let alias = self.parse_optional_alias()?;
            Ok(TableFactor::Derived {
                query: Box::new(query),
                alias,
            })
        } else {
            let (schema, name) = self.parse_schema_qualified_ident()?;
            let alias = self.parse_optional_alias()?;
            Ok(TableFactor::Table {
                schema,
                name,
                alias,
            })
        }
    }

    fn parse_order_by_list(&mut self) -> Result<Vec<OrderByExpr>, SqlError> {
        self.parse_comma_list(|p| {
            let expr = p.parse_expr(0)?;
            let collation = if p.eat_ident_ci("collate") {
                Some(p.parse_ident_or_string()?)
            } else {
                None
            };
            let order = if p.eat_kw(Keyword::Asc) {
                Some(SortOrder::Asc)
            } else if p.eat_kw(Keyword::Desc) {
                Some(SortOrder::Desc)
            } else {
                None
            };
            let nulls = if p.eat_kw(Keyword::Nulls) {
                if p.eat_kw(Keyword::First) {
                    Some(NullsOrder::First)
                } else if p.eat_kw(Keyword::Last) {
                    Some(NullsOrder::Last)
                } else {
                    return Err(SqlError::parse(
                        p.span(),
                        "expected FIRST or LAST after NULLS",
                    ));
                }
            } else {
                None
            };
            Ok(OrderByExpr {
                expr,
                order,
                nulls,
                collation,
            })
        })
    }

    // ------------------------------------------------------------------
    // Transactions
    // ------------------------------------------------------------------

    fn parse_begin(&mut self) -> Result<BeginStmt, SqlError> {
        self.expect_kw(Keyword::Begin, "expected BEGIN")?;
        let mode = if self.eat_kw(Keyword::Si) {
            self.eat_kw(Keyword::Transaction);
            BeginMode::Si
        } else if self.eat_kw(Keyword::Ssi) {
            self.eat_kw(Keyword::Transaction);
            BeginMode::Ssi
        } else {
            self.eat_kw(Keyword::Transaction);
            BeginMode::Default
        };
        Ok(BeginStmt { mode })
    }

    fn parse_rollback(&mut self) -> Result<RollbackStmt, SqlError> {
        self.expect_kw(Keyword::Rollback, "expected ROLLBACK")?;
        let to_savepoint = if self.eat_kw(Keyword::To) {
            self.eat_kw(Keyword::Savepoint);
            Some(self.parse_ident()?)
        } else {
            self.eat_kw(Keyword::Transaction);
            None
        };
        Ok(RollbackStmt { to_savepoint })
    }

    // ------------------------------------------------------------------
    // Pratt expression parser
    // ------------------------------------------------------------------

    fn parse_expr(&mut self, min_bp: u8) -> Result<Expr, SqlError> {
        let mut lhs = self.parse_prefix()?;

        loop {
            // Postfix COLLATE binds tightest so `col COLLATE NOCASE = 'a'` attaches to `col`.
            if self.is_ident_ci("collate") {
                self.bump();
                let collation = self.parse_ident_or_string()?;
                lhs = Expr::Collate {
                    expr: Box::new(lhs),
                    collation,
                };
                continue;
            }
            // Postfix predicate operators bind at BP_CMP so `BETWEEN a AND b`
            // parses bounds at BP_CMP + 1 without swallowing logical AND.
            if BP_CMP >= min_bp {
                if self.eat_kw(Keyword::Is) {
                    let negated = self.eat_kw(Keyword::Not);
                    self.expect_kw(Keyword::Null, "expected NULL after IS [NOT]")?;
                    lhs = Expr::IsNull {
                        expr: Box::new(lhs),
                        negated,
                    };
                    continue;
                }

                let negated = self.is_kw(Keyword::Not)
                    && matches!(
                        self.peek_at(1),
                        TokenKind::Keyword(Keyword::In | Keyword::Between | Keyword::Like)
                    );
                if negated {
                    self.bump();
                }

                if self.eat_kw(Keyword::In) {
                    self.expect(&TokenKind::LParen, "expected '(' after IN")?;
                    if matches!(
                        self.peek_kind(),
                        TokenKind::Keyword(Keyword::Select | Keyword::With)
                    ) {
                        let subquery = self.parse_query()?;
                        self.expect(&TokenKind::RParen, "expected ')' after IN subquery")?;
                        lhs = Expr::InSubquery {
                            expr: Box::new(lhs),
                            subquery: Box::new(subquery),
                            negated,
                        };
                    } else {
                        let list = self.parse_comma_list(|p| p.parse_expr(0))?;
                        self.expect(&TokenKind::RParen, "expected ')' after IN list")?;
                        lhs = Expr::InList {
                            expr: Box::new(lhs),
                            list,
                            negated,
                        };
                    }
                    continue;
                }

                if self.eat_kw(Keyword::Between) {
                    let low = self.parse_expr(BP_CMP + 1)?;
                    self.expect_kw(Keyword::And, "expected AND in BETWEEN expression")?;
                    let high = self.parse_expr(BP_CMP + 1)?;
                    lhs = Expr::Between {
                        expr: Box::new(lhs),
                        low: Box::new(low),
                        high: Box::new(high),
                        negated,
                    };
                    continue;
                }

                if self.eat_kw(Keyword::Like) {
                    let pattern = self.parse_expr(BP_CMP + 1)?;
                    lhs = Expr::Like {
                        expr: Box::new(lhs),
                        pattern: Box::new(pattern),
                        negated,
                    };
                    continue;
                }

                if negated {
                    unreachable!("checked lookahead guarantees IN/BETWEEN/LIKE after NOT");
                }
            }

            let Some((op, l_bp, r_bp)) = self.infix_bp() else {
                break;
            };
            if l_bp < min_bp {
                break;
            }
            self.bump();
            // Lower `dt + INTERVAL n UNIT` / `dt - INTERVAL n UNIT` directly onto DATE_ADD/DATE_SUB.
            if matches!(op, BinaryOp::Add | BinaryOp::Sub) && self.is_ident_ci("interval") {
                let secs = self.parse_interval_seconds()?;
                let fn_name = if op == BinaryOp::Add {
                    "DATE_ADD"
                } else {
                    "DATE_SUB"
                };
                lhs = Expr::FunctionCall {
                    name: fn_name.to_string(),
                    distinct: false,
                    args: vec![FunctionArg::Expr(lhs), FunctionArg::Expr(secs)],
                    over: None,
                };
                continue;
            }
            let rhs = self.parse_expr(r_bp)?;
            lhs = Expr::Binary {
                left: Box::new(lhs),
                op,
                right: Box::new(rhs),
            };
        }

        Ok(lhs)
    }

    fn infix_bp(&self) -> Option<(BinaryOp, u8, u8)> {
        Some(match self.peek_kind() {
            TokenKind::Keyword(Keyword::Or) => (BinaryOp::Or, BP_OR, BP_OR + 1),
            TokenKind::Keyword(Keyword::And) => (BinaryOp::And, BP_AND, BP_AND + 1),
            TokenKind::Eq => (BinaryOp::Eq, BP_CMP, BP_CMP + 1),
            TokenKind::NotEq => (BinaryOp::NotEq, BP_CMP, BP_CMP + 1),
            TokenKind::Lt => (BinaryOp::Lt, BP_CMP, BP_CMP + 1),
            TokenKind::LtEq => (BinaryOp::LtEq, BP_CMP, BP_CMP + 1),
            TokenKind::Gt => (BinaryOp::Gt, BP_CMP, BP_CMP + 1),
            TokenKind::GtEq => (BinaryOp::GtEq, BP_CMP, BP_CMP + 1),
            TokenKind::AtGt => (BinaryOp::JsonContains, BP_CMP, BP_CMP + 1),
            TokenKind::Concat => (BinaryOp::Concat, BP_CONCAT, BP_CONCAT + 1),
            TokenKind::Plus => (BinaryOp::Add, BP_ADD, BP_ADD + 1),
            TokenKind::Minus => (BinaryOp::Sub, BP_ADD, BP_ADD + 1),
            TokenKind::Star => (BinaryOp::Mul, BP_MUL, BP_MUL + 1),
            TokenKind::Slash => (BinaryOp::Div, BP_MUL, BP_MUL + 1),
            TokenKind::Percent => (BinaryOp::Mod, BP_MUL, BP_MUL + 1),
            TokenKind::Arrow => (BinaryOp::JsonGet, BP_JSON, BP_JSON + 1),
            TokenKind::DoubleArrow => (BinaryOp::JsonGetText, BP_JSON, BP_JSON + 1),
            _ => return None,
        })
    }

    fn parse_prefix(&mut self) -> Result<Expr, SqlError> {
        match self.peek_kind().clone() {
            TokenKind::Keyword(Keyword::Not) => {
                self.bump();
                if self.eat_kw(Keyword::Exists) {
                    self.expect(&TokenKind::LParen, "expected '(' after EXISTS")?;
                    let subquery = self.parse_query()?;
                    self.expect(&TokenKind::RParen, "expected ')' after EXISTS subquery")?;
                    return Ok(Expr::Exists {
                        subquery: Box::new(subquery),
                        negated: true,
                    });
                }
                let expr = self.parse_expr(BP_NOT)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(expr),
                })
            }
            TokenKind::Keyword(Keyword::Exists) => {
                self.bump();
                self.expect(&TokenKind::LParen, "expected '(' after EXISTS")?;
                let subquery = self.parse_query()?;
                self.expect(&TokenKind::RParen, "expected ')' after EXISTS subquery")?;
                Ok(Expr::Exists {
                    subquery: Box::new(subquery),
                    negated: false,
                })
            }
            TokenKind::Minus => {
                self.bump();
                let expr = self.parse_expr(BP_UNARY)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Neg,
                    expr: Box::new(expr),
                })
            }
            TokenKind::Plus => {
                self.bump();
                let expr = self.parse_expr(BP_UNARY)?;
                Ok(Expr::Unary {
                    op: UnaryOp::Pos,
                    expr: Box::new(expr),
                })
            }
            TokenKind::Keyword(Keyword::Null) => {
                self.bump();
                Ok(Expr::Literal(Literal::Null))
            }
            TokenKind::Keyword(Keyword::True) => {
                self.bump();
                Ok(Expr::Literal(Literal::Bool(true)))
            }
            TokenKind::Keyword(Keyword::False) => {
                self.bump();
                Ok(Expr::Literal(Literal::Bool(false)))
            }
            TokenKind::Int(v) => {
                self.bump();
                Ok(Expr::Literal(Literal::Int(v)))
            }
            TokenKind::Float(v) => {
                self.bump();
                Ok(Expr::Literal(Literal::Float(v)))
            }
            TokenKind::String(s) => {
                self.bump();
                Ok(Expr::Literal(Literal::Text(s)))
            }
            TokenKind::Blob(b) => {
                self.bump();
                Ok(Expr::Literal(Literal::Blob(b)))
            }
            TokenKind::Placeholder => {
                self.bump();
                Ok(Expr::Param(ParamRef::Positional))
            }
            TokenKind::IndexedParam(i) => {
                self.bump();
                Ok(Expr::Param(ParamRef::Indexed(i)))
            }
            TokenKind::Keyword(Keyword::Case) => self.parse_case_expr(),
            TokenKind::Keyword(Keyword::Cast) => self.parse_cast_expr(),
            TokenKind::LParen => {
                self.bump();
                if matches!(
                    self.peek_kind(),
                    TokenKind::Keyword(Keyword::Select | Keyword::With)
                ) {
                    let subquery = self.parse_query()?;
                    self.expect(&TokenKind::RParen, "expected ')' after subquery")?;
                    Ok(Expr::Subquery(Box::new(subquery)))
                } else {
                    let inner = self.parse_expr(0)?;
                    self.expect(&TokenKind::RParen, "expected ')'")?;
                    Ok(Expr::Nested(Box::new(inner)))
                }
            }
            // Allow `LEFT(...)`, `RIGHT(...)`, `IF(...)`, and `VALUES(...)` as function calls.
            TokenKind::Keyword(
                kw @ (Keyword::Left | Keyword::Right | Keyword::If | Keyword::Values),
            ) if self.peek_at(1) == &TokenKind::LParen => {
                let name = format!("{kw:?}").to_ascii_lowercase();
                self.bump();
                self.parse_function_call(name)
            }
            // `MATCH(col) AGAINST(query [IN NATURAL LANGUAGE MODE | IN BOOLEAN MODE])`
            // lowered directly to `bm25_match(col, query)` for full executor & index pushdown parity.
            TokenKind::Ident { .. }
                if self.is_ident_ci("match") && self.peek_at(1) == &TokenKind::LParen =>
            {
                let start_pos = self.pos;
                self.bump(); // MATCH
                self.expect(&TokenKind::LParen, "expected '(' after MATCH")?;
                let col_expr = self.parse_expr(0)?;
                self.expect(&TokenKind::RParen, "expected ')' after MATCH column")?;
                if self.eat_ident_ci("against") {
                    self.expect(&TokenKind::LParen, "expected '(' after AGAINST")?;
                    // Bind above BP_CMP so trailing `IN NATURAL LANGUAGE MODE` / `IN BOOLEAN MODE`
                    // is not swallowed by the postfix SQL `IN (...)` predicate parser.
                    let query_expr = self.parse_expr(BP_CMP + 1)?;
                    // Optional search modifier clause.
                    if self.eat_kw(Keyword::In) {
                        if self.eat_ident_ci("natural") {
                            let _ = self.eat_ident_ci("language");
                            let _ = self.eat_ident_ci("mode");
                        } else if self.eat_kw(Keyword::Boolean) {
                            let _ = self.eat_ident_ci("mode");
                        }
                    }
                    self.expect(&TokenKind::RParen, "expected ')' after AGAINST query")?;
                    Ok(Expr::FunctionCall {
                        name: "bm25_match".to_string(),
                        distinct: false,
                        args: vec![FunctionArg::Expr(col_expr), FunctionArg::Expr(query_expr)],
                        over: None,
                    })
                } else {
                    // Fall back to regular function call named `match(...)` if no AGAINST follows.
                    self.pos = start_pos;
                    let first = self.parse_ident()?;
                    self.parse_function_call(first)
                }
            }
            TokenKind::Ident { .. }
                if self.is_ident_ci("current_timestamp")
                    && self.peek_at(1) != &TokenKind::LParen =>
            {
                self.bump();
                Ok(Expr::FunctionCall {
                    name: "CURRENT_TIMESTAMP".to_string(),
                    distinct: false,
                    args: Vec::new(),
                    over: None,
                })
            }
            TokenKind::Ident { .. } => {
                let first = self.parse_ident()?;
                if self.peek_kind() == &TokenKind::LParen {
                    self.parse_function_call(first)
                } else if self.eat(&TokenKind::Dot) {
                    let col = self.parse_ident()?;
                    Ok(Expr::Column(ColumnRef {
                        table: Some(first),
                        column: col,
                    }))
                } else {
                    Ok(Expr::Column(ColumnRef {
                        table: None,
                        column: first,
                    }))
                }
            }
            TokenKind::Keyword(kw) if kw.is_contextual_ident() => {
                let first = self.parse_ident()?;
                if self.peek_kind() == &TokenKind::LParen {
                    self.parse_function_call(first)
                } else if self.eat(&TokenKind::Dot) {
                    let col = self.parse_ident()?;
                    Ok(Expr::Column(ColumnRef {
                        table: Some(first),
                        column: col,
                    }))
                } else {
                    Ok(Expr::Column(ColumnRef {
                        table: None,
                        column: first,
                    }))
                }
            }
            _ => Err(SqlError::parse(self.span(), "expected expression")),
        }
    }

    fn parse_case_expr(&mut self) -> Result<Expr, SqlError> {
        self.expect_kw(Keyword::Case, "expected CASE")?;
        let operand = if !self.is_kw(Keyword::When) {
            Some(Box::new(self.parse_expr(0)?))
        } else {
            None
        };
        let mut when_clauses = Vec::new();
        while self.eat_kw(Keyword::When) {
            let cond = self.parse_expr(0)?;
            self.expect_kw(Keyword::Then, "expected THEN after WHEN condition")?;
            let result = self.parse_expr(0)?;
            when_clauses.push((cond, result));
        }
        if when_clauses.is_empty() {
            return Err(SqlError::parse(
                self.span(),
                "CASE expression requires at least one WHEN clause",
            ));
        }
        let else_clause = if self.eat_kw(Keyword::Else) {
            Some(Box::new(self.parse_expr(0)?))
        } else {
            None
        };
        self.expect_kw(Keyword::End, "expected END to close CASE expression")?;
        Ok(Expr::Case {
            operand,
            when_clauses,
            else_clause,
        })
    }

    fn parse_cast_expr(&mut self) -> Result<Expr, SqlError> {
        self.expect_kw(Keyword::Cast, "expected CAST")?;
        self.expect(&TokenKind::LParen, "expected '(' after CAST")?;
        let expr = self.parse_expr(0)?;
        self.expect_kw(Keyword::As, "expected AS inside CAST")?;
        let data_type = self.parse_data_type()?;
        self.expect(&TokenKind::RParen, "expected ')' after CAST type")?;
        Ok(Expr::Cast {
            expr: Box::new(expr),
            data_type,
        })
    }

    fn parse_interval_seconds(&mut self) -> Result<Expr, SqlError> {
        self.bump(); // INTERVAL
        let qty = self.parse_expr(BP_UNARY)?;
        let span = self.span();
        let unit = self.parse_ident()?;
        let upper = unit.to_ascii_uppercase();
        if matches!(upper.as_str(), "MONTH" | "MONTHS") {
            return Ok(Expr::FunctionCall {
                name: "__INTERVAL_MONTHS".to_string(),
                distinct: false,
                args: vec![FunctionArg::Expr(qty)],
                over: None,
            });
        }
        if matches!(upper.as_str(), "YEAR" | "YEARS") {
            return Ok(Expr::FunctionCall {
                name: "__INTERVAL_MONTHS".to_string(),
                distinct: false,
                args: vec![FunctionArg::Expr(Expr::Binary {
                    left: Box::new(qty),
                    op: BinaryOp::Mul,
                    right: Box::new(Expr::Literal(Literal::Int(12))),
                })],
                over: None,
            });
        }
        let secs: i64 = match upper.as_str() {
            "SECOND" | "SECONDS" => 1,
            "MINUTE" | "MINUTES" => 60,
            "HOUR" | "HOURS" => 3_600,
            "DAY" | "DAYS" => 86_400,
            "WEEK" | "WEEKS" => 604_800,
            _ => {
                return Err(SqlError::parse(
                    span,
                    format!(
                        "unsupported INTERVAL unit '{unit}' (expected SECOND, MINUTE, HOUR, DAY, WEEK, MONTH, or YEAR)"
                    ),
                ));
            }
        };
        Ok(if secs == 1 {
            qty
        } else {
            Expr::Binary {
                left: Box::new(qty),
                op: BinaryOp::Mul,
                right: Box::new(Expr::Literal(Literal::Int(secs))),
            }
        })
    }

    fn parse_function_call(&mut self, name: String) -> Result<Expr, SqlError> {
        self.expect(&TokenKind::LParen, "expected '(' for function call")?;
        let upper = name.to_ascii_uppercase();
        let mut distinct = false;
        let args = if self.eat(&TokenKind::RParen) {
            Vec::new()
        } else {
            distinct = self.eat_kw(Keyword::Distinct);
            let mut arg_idx = 0usize;
            let mut args = self.parse_comma_list(|p| {
                let idx = arg_idx;
                arg_idx += 1;
                if p.eat(&TokenKind::Star) {
                    Ok(FunctionArg::Wildcard)
                } else if idx == 0
                    && matches!(upper.as_str(), "TIMESTAMPDIFF" | "TIMESTAMPADD")
                    && p.peek_kind().as_ident_ci().is_some()
                    && p.peek_at(1) == &TokenKind::Comma
                {
                    let unit = p.parse_ident()?;
                    Ok(FunctionArg::Expr(Expr::Literal(Literal::Text(
                        unit.to_ascii_uppercase(),
                    ))))
                } else if p.is_ident_ci("interval")
                    && !p.is_ident_ci_at(1, "separator")
                    && p.peek_at(1) != &TokenKind::Comma
                    && p.peek_at(1) != &TokenKind::RParen
                {
                    Ok(FunctionArg::Expr(p.parse_interval_seconds()?))
                } else {
                    Ok(FunctionArg::Expr(p.parse_expr(0)?))
                }
            })?;
            // `GROUP_CONCAT([DISTINCT] expr [SEPARATOR ','])`.
            if upper == "GROUP_CONCAT" && self.eat_ident_ci("separator") {
                let sep = self.consume_string_literal("expected string literal after SEPARATOR")?;
                args.push(FunctionArg::Expr(Expr::Literal(Literal::Text(sep))));
            }
            self.expect(&TokenKind::RParen, "expected ')' after function arguments")?;
            args
        };
        let over = if self.eat_kw(Keyword::Over) {
            Some(self.parse_window_spec()?)
        } else {
            None
        };
        Ok(Expr::FunctionCall {
            name,
            distinct,
            args,
            over,
        })
    }

    fn parse_window_spec(&mut self) -> Result<WindowSpec, SqlError> {
        self.expect(&TokenKind::LParen, "expected '(' after OVER")?;
        let partition_by = if self.eat_kw(Keyword::Partition) {
            self.expect_kw(Keyword::By, "expected BY after PARTITION")?;
            self.parse_comma_list(|p| p.parse_expr(0))?
        } else {
            Vec::new()
        };
        let order_by = if self.eat_kw(Keyword::Order) {
            self.expect_kw(Keyword::By, "expected BY after ORDER")?;
            self.parse_order_by_list()?
        } else {
            Vec::new()
        };
        let frame = self.parse_optional_window_frame()?;
        self.expect(
            &TokenKind::RParen,
            "expected ')' after window specification",
        )?;
        Ok(WindowSpec {
            partition_by,
            order_by,
            frame,
        })
    }

    fn parse_optional_window_frame(&mut self) -> Result<Option<WindowFrame>, SqlError> {
        let units = if self.eat_ident_ci("rows") {
            WindowFrameUnits::Rows
        } else if self.eat_ident_ci("range") {
            WindowFrameUnits::Range
        } else if self.eat_ident_ci("groups") {
            WindowFrameUnits::Groups
        } else {
            return Ok(None);
        };
        if self.eat_kw(Keyword::Between) {
            let start = self.parse_window_frame_bound()?;
            self.expect_kw(Keyword::And, "expected AND in window frame BETWEEN clause")?;
            let end = self.parse_window_frame_bound()?;
            Ok(Some(WindowFrame {
                units,
                start,
                end: Some(end),
            }))
        } else {
            let start = self.parse_window_frame_bound()?;
            Ok(Some(WindowFrame {
                units,
                start,
                end: None,
            }))
        }
    }

    fn parse_window_frame_bound(&mut self) -> Result<WindowFrameBound, SqlError> {
        if self.eat_ident_ci("unbounded") {
            if self.eat_ident_ci("preceding") {
                Ok(WindowFrameBound::UnboundedPreceding)
            } else if self.eat_ident_ci("following") {
                Ok(WindowFrameBound::UnboundedFollowing)
            } else {
                Err(SqlError::parse(
                    self.span(),
                    "expected PRECEDING or FOLLOWING after UNBOUNDED",
                ))
            }
        } else if self.eat_ident_ci("current") {
            if !self.eat_kw(Keyword::Row) {
                return Err(SqlError::parse(
                    self.span(),
                    "expected ROW after CURRENT in window frame",
                ));
            }
            Ok(WindowFrameBound::CurrentRow)
        } else {
            let offset = self.parse_expr(BP_PRIMARY)?;
            if self.eat_ident_ci("preceding") {
                Ok(WindowFrameBound::Preceding(Box::new(offset)))
            } else if self.eat_ident_ci("following") {
                Ok(WindowFrameBound::Following(Box::new(offset)))
            } else {
                Err(SqlError::parse(
                    self.span(),
                    "expected PRECEDING or FOLLOWING in window frame bound",
                ))
            }
        }
    }
}

// Binding powers ordered from lowest to highest precedence.
const BP_OR: u8 = 10;
const BP_AND: u8 = 20;
const BP_NOT: u8 = 30;
const BP_CMP: u8 = 40;
const BP_CONCAT: u8 = 50;
const BP_ADD: u8 = 60;
const BP_MUL: u8 = 70;
const BP_JSON: u8 = 75;
const BP_UNARY: u8 = 80;
const BP_PRIMARY: u8 = 90;

/// Rewrites `VALUES(col)` calls inside `ON DUPLICATE KEY UPDATE` to `excluded.col`.
fn rewrite_values_to_excluded(expr: &mut Expr) {
    match expr {
        Expr::FunctionCall {
            name,
            distinct: false,
            args,
            over: None,
        } if name.eq_ignore_ascii_case("values") && args.len() == 1 => {
            if let FunctionArg::Expr(Expr::Column(ColumnRef { column, .. })) = &args[0] {
                *expr = Expr::Column(ColumnRef {
                    table: Some("excluded".to_string()),
                    column: column.clone(),
                });
                return;
            }
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    rewrite_values_to_excluded(e);
                }
            }
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => rewrite_values_to_excluded(expr),
        Expr::Binary { left, right, .. } => {
            rewrite_values_to_excluded(left);
            rewrite_values_to_excluded(right);
        }
        Expr::InList { expr, list, .. } => {
            rewrite_values_to_excluded(expr);
            for e in list {
                rewrite_values_to_excluded(e);
            }
        }
        Expr::InSubquery { expr, .. } => rewrite_values_to_excluded(expr),
        Expr::Between {
            expr, low, high, ..
        } => {
            rewrite_values_to_excluded(expr);
            rewrite_values_to_excluded(low);
            rewrite_values_to_excluded(high);
        }
        Expr::Like { expr, pattern, .. } => {
            rewrite_values_to_excluded(expr);
            rewrite_values_to_excluded(pattern);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                rewrite_values_to_excluded(op);
            }
            for (w, t) in when_clauses {
                rewrite_values_to_excluded(w);
                rewrite_values_to_excluded(t);
            }
            if let Some(el) = else_clause {
                rewrite_values_to_excluded(el);
            }
        }
        Expr::FunctionCall { args, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    rewrite_values_to_excluded(e);
                }
            }
        }
        Expr::Literal(_)
        | Expr::Column(_)
        | Expr::Param(_)
        | Expr::Exists { .. }
        | Expr::Subquery(_) => {}
    }
}

/// Qualifies bare column references with `table` (used in `ON DUPLICATE KEY UPDATE` so
/// `col = col + VALUES(col)` resolves unambiguously against the existing target row).
fn qualify_unqualified_cols(expr: &mut Expr, table: &str) {
    match expr {
        Expr::Column(cr) if cr.table.is_none() => {
            cr.table = Some(table.to_string());
        }
        Expr::Unary { expr, .. }
        | Expr::IsNull { expr, .. }
        | Expr::Cast { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Nested(expr) => qualify_unqualified_cols(expr, table),
        Expr::Binary { left, right, .. } => {
            qualify_unqualified_cols(left, table);
            qualify_unqualified_cols(right, table);
        }
        Expr::InList { expr, list, .. } => {
            qualify_unqualified_cols(expr, table);
            for e in list {
                qualify_unqualified_cols(e, table);
            }
        }
        Expr::InSubquery { expr, .. } => qualify_unqualified_cols(expr, table),
        Expr::Between {
            expr, low, high, ..
        } => {
            qualify_unqualified_cols(expr, table);
            qualify_unqualified_cols(low, table);
            qualify_unqualified_cols(high, table);
        }
        Expr::Like { expr, pattern, .. } => {
            qualify_unqualified_cols(expr, table);
            qualify_unqualified_cols(pattern, table);
        }
        Expr::Case {
            operand,
            when_clauses,
            else_clause,
        } => {
            if let Some(op) = operand {
                qualify_unqualified_cols(op, table);
            }
            for (w, t) in when_clauses {
                qualify_unqualified_cols(w, table);
                qualify_unqualified_cols(t, table);
            }
            if let Some(el) = else_clause {
                qualify_unqualified_cols(el, table);
            }
        }
        Expr::FunctionCall { args, .. } => {
            for a in args {
                if let FunctionArg::Expr(e) = a {
                    qualify_unqualified_cols(e, table);
                }
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_create_index_using_methods_and_drop_index() {
        let stmts = parse_sql(
            "CREATE INDEX idx_bt ON docs (id);
             CREATE UNIQUE INDEX IF NOT EXISTS idx_bt2 ON docs (email) USING btree;
             CREATE INDEX idx_emb ON docs (embedding) USING vamana;
             CREATE INDEX idx_emb_pg ON docs USING vamana (embedding);
             CREATE INDEX idx_body ON docs (body) USING bm25;
             DROP INDEX idx_bt;
             DROP INDEX IF EXISTS idx_body;",
        )
        .unwrap();
        assert_eq!(stmts.len(), 7);

        match &stmts[0] {
            Statement::CreateIndex(ci) => {
                assert_eq!(ci.name, "idx_bt");
                assert_eq!(ci.using, IndexMethod::BTree);
                assert!(!ci.unique);
            }
            other => panic!("expected CreateIndex, got {other:?}"),
        }
        match &stmts[1] {
            Statement::CreateIndex(ci) => {
                assert!(ci.unique);
                assert!(ci.if_not_exists);
                assert_eq!(ci.using, IndexMethod::BTree);
            }
            other => panic!("expected CreateIndex, got {other:?}"),
        }
        match &stmts[2] {
            Statement::CreateIndex(ci) => {
                assert_eq!(ci.name, "idx_emb");
                assert_eq!(ci.table, "docs");
                assert_eq!(ci.columns[0].name, "embedding");
                assert_eq!(ci.using, IndexMethod::Vamana);
            }
            other => panic!("expected CreateIndex, got {other:?}"),
        }
        match &stmts[3] {
            Statement::CreateIndex(ci) => {
                assert_eq!(ci.name, "idx_emb_pg");
                assert_eq!(ci.using, IndexMethod::Vamana);
            }
            other => panic!("expected CreateIndex, got {other:?}"),
        }
        match &stmts[4] {
            Statement::CreateIndex(ci) => {
                assert_eq!(ci.name, "idx_body");
                assert_eq!(ci.using, IndexMethod::Bm25);
            }
            other => panic!("expected CreateIndex, got {other:?}"),
        }
        assert!(matches!(
            &stmts[5],
            Statement::DropIndex(d) if !d.if_exists && d.name == "idx_bt"
        ));
        assert!(matches!(
            &stmts[6],
            Statement::DropIndex(d) if d.if_exists && d.name == "idx_body"
        ));

        assert!(parse_one("CREATE INDEX bad ON docs (a) USING unknown_idx;").is_err());
        assert!(parse_one("CREATE INDEX dup ON docs USING btree (a) USING vamana;").is_err());
    }

    #[test]
    fn parse_sql_with_source_preserves_individual_ddl_slices() {
        let sql = "
            -- lead comment
            CREATE TABLE items (id INT PRIMARY KEY, body TEXT);
            CREATE TRIGGER trg_ins AFTER INSERT ON items FOR EACH ROW BEGIN
                INSERT INTO items VALUES (NEW.id + 100, 'copied');
            END;
            CREATE INDEX idx_body ON items (body) USING bm25;
        ";
        let pairs = parse_sql_with_source(sql).unwrap();
        assert_eq!(pairs.len(), 3);
        assert_eq!(
            pairs[0].1,
            "CREATE TABLE items (id INT PRIMARY KEY, body TEXT)"
        );
        assert!(pairs[1].1.starts_with("CREATE TRIGGER trg_ins"));
        assert!(pairs[1].1.ends_with("END"));
        assert_eq!(
            pairs[2].1,
            "CREATE INDEX idx_body ON items (body) USING bm25"
        );
        // Verify each captured slice re-parses cleanly into an identical AST.
        for (ast, slice) in &pairs {
            assert_eq!(&parse_one(slice).unwrap(), ast);
        }
    }
}
