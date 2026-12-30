//! Clean-room SQL lexer with accurate 1-indexed `Span` tracking.

use crate::error::{Span, SqlError};

/// SQL keywords recognized case-insensitively by the lexer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keyword {
    // DDL
    Create,
    Drop,
    Alter,
    Database,
    Table,
    Virtual,
    Trigger,
    Before,
    After,
    For,
    Each,
    Generated,
    Always,
    Stored,
    Index,
    View,
    Live,
    If,
    Exists,
    On,
    As,
    Strict,
    Using,
    Row,
    Columnar,
    Primary,
    Key,
    Not,
    Null,
    Unique,
    Default,
    Check,
    References,
    Foreign,
    Constraint,
    // DML
    Insert,
    Into,
    Values,
    Conflict,
    Do,
    Nothing,
    Update,
    Set,
    Returning,
    Delete,
    // Queries & clauses
    With,
    Recursive,
    Select,
    Distinct,
    From,
    Where,
    Group,
    By,
    Having,
    Order,
    Asc,
    Desc,
    Nulls,
    First,
    Last,
    Limit,
    Offset,
    Union,
    All,
    Intersect,
    Except,
    Inner,
    Left,
    Right,
    Full,
    Outer,
    Cross,
    Join,
    // Expressions
    And,
    Or,
    Is,
    In,
    Between,
    Like,
    Case,
    When,
    Then,
    Else,
    End,
    Cast,
    Over,
    Partition,
    True,
    False,
    // Types
    Int,
    Integer,
    Float,
    Real,
    Double,
    Text,
    Varchar,
    Blob,
    Bool,
    Boolean,
    Timestamp,
    Uuid,
    Ip,
    Jsonb,
    Vector,
    // Transactions & diagnostics
    Begin,
    Si,
    Ssi,
    Transaction,
    Commit,
    Rollback,
    To,
    Savepoint,
    Release,
    Explain,
}

impl Keyword {
    /// Parses an ASCII identifier (case-insensitive) into a [`Keyword`], if it matches one.
    pub fn from_ident(s: &str) -> Option<Self> {
        // Fast length guard avoids unnecessary allocations; match on lowercase bytes.
        if s.len() > 11 {
            return None;
        }
        let mut buf = [0u8; 11];
        for (i, b) in s.bytes().enumerate() {
            if !b.is_ascii() {
                return None;
            }
            buf[i] = b.to_ascii_lowercase();
        }
        let lower = &buf[..s.len()];
        Some(match lower {
            b"create" => Self::Create,
            b"drop" => Self::Drop,
            b"alter" => Self::Alter,
            b"database" => Self::Database,
            b"table" => Self::Table,
            b"virtual" => Self::Virtual,
            b"trigger" => Self::Trigger,
            b"before" => Self::Before,
            b"after" => Self::After,
            b"for" => Self::For,
            b"each" => Self::Each,
            b"generated" => Self::Generated,
            b"always" => Self::Always,
            b"stored" => Self::Stored,
            b"index" => Self::Index,
            b"view" => Self::View,
            b"live" => Self::Live,
            b"if" => Self::If,
            b"exists" => Self::Exists,
            b"on" => Self::On,
            b"as" => Self::As,
            b"strict" => Self::Strict,
            b"using" => Self::Using,
            b"row" => Self::Row,
            b"columnar" => Self::Columnar,
            b"primary" => Self::Primary,
            b"key" => Self::Key,
            b"not" => Self::Not,
            b"null" => Self::Null,
            b"unique" => Self::Unique,
            b"default" => Self::Default,
            b"check" => Self::Check,
            b"references" => Self::References,
            b"foreign" => Self::Foreign,
            b"constraint" => Self::Constraint,
            b"insert" => Self::Insert,
            b"into" => Self::Into,
            b"values" => Self::Values,
            b"conflict" => Self::Conflict,
            b"do" => Self::Do,
            b"nothing" => Self::Nothing,
            b"update" => Self::Update,
            b"set" => Self::Set,
            b"returning" => Self::Returning,
            b"delete" => Self::Delete,
            b"with" => Self::With,
            b"recursive" => Self::Recursive,
            b"select" => Self::Select,
            b"distinct" => Self::Distinct,
            b"from" => Self::From,
            b"where" => Self::Where,
            b"group" => Self::Group,
            b"by" => Self::By,
            b"having" => Self::Having,
            b"order" => Self::Order,
            b"asc" => Self::Asc,
            b"desc" => Self::Desc,
            b"nulls" => Self::Nulls,
            b"first" => Self::First,
            b"last" => Self::Last,
            b"limit" => Self::Limit,
            b"offset" => Self::Offset,
            b"union" => Self::Union,
            b"all" => Self::All,
            b"intersect" => Self::Intersect,
            b"except" => Self::Except,
            b"inner" => Self::Inner,
            b"left" => Self::Left,
            b"right" => Self::Right,
            b"full" => Self::Full,
            b"outer" => Self::Outer,
            b"cross" => Self::Cross,
            b"join" => Self::Join,
            b"and" => Self::And,
            b"or" => Self::Or,
            b"is" => Self::Is,
            b"in" => Self::In,
            b"between" => Self::Between,
            b"like" => Self::Like,
            b"case" => Self::Case,
            b"when" => Self::When,
            b"then" => Self::Then,
            b"else" => Self::Else,
            b"end" => Self::End,
            b"cast" => Self::Cast,
            b"over" => Self::Over,
            b"partition" => Self::Partition,
            b"true" => Self::True,
            b"false" => Self::False,
            b"int" => Self::Int,
            b"integer" => Self::Integer,
            b"float" => Self::Float,
            b"real" => Self::Real,
            b"double" => Self::Double,
            b"text" => Self::Text,
            b"varchar" => Self::Varchar,
            b"blob" => Self::Blob,
            b"bool" => Self::Bool,
            b"boolean" => Self::Boolean,
            b"timestamp" => Self::Timestamp,
            b"uuid" => Self::Uuid,
            b"ip" => Self::Ip,
            b"jsonb" => Self::Jsonb,
            b"vector" => Self::Vector,
            b"begin" => Self::Begin,
            b"si" => Self::Si,
            b"ssi" => Self::Ssi,
            b"transaction" => Self::Transaction,
            b"commit" => Self::Commit,
            b"rollback" => Self::Rollback,
            b"to" => Self::To,
            b"savepoint" => Self::Savepoint,
            b"release" => Self::Release,
            b"explain" => Self::Explain,
            _ => return None,
        })
    }

    /// Returns true if this keyword is safe to accept as a bare column/table identifier
    /// or alias without colliding with major SQL clause boundaries.
    pub const fn is_contextual_ident(self) -> bool {
        matches!(
            self,
            Self::Database
                | Self::Live
                | Self::Virtual
                | Self::Trigger
                | Self::Before
                | Self::After
                | Self::For
                | Self::Each
                | Self::Generated
                | Self::Always
                | Self::Stored
                | Self::View
                | Self::Index
                | Self::Strict
                | Self::Row
                | Self::Columnar
                | Self::Key
                | Self::Conflict
                | Self::Do
                | Self::Nothing
                | Self::First
                | Self::Last
                | Self::Nulls
                | Self::Partition
                | Self::Int
                | Self::Integer
                | Self::Float
                | Self::Real
                | Self::Double
                | Self::Text
                | Self::Varchar
                | Self::Blob
                | Self::Bool
                | Self::Boolean
                | Self::Timestamp
                | Self::Uuid
                | Self::Ip
                | Self::Jsonb
                | Self::Vector
                | Self::Si
                | Self::Ssi
                | Self::Transaction
                | Self::Savepoint
                | Self::Release
                | Self::Explain
                | Self::Recursive
                | Self::Returning
        )
    }
}

/// Token variants emitted by [`tokenize`].
#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    Keyword(Keyword),
    /// Bare or quoted identifier. `quoted` is true for `"..."` and `` `...` ``.
    Ident {
        name: String,
        quoted: bool,
    },
    String(String),
    Int(i64),
    Float(f64),
    Blob(Vec<u8>),
    /// Anonymous `?` parameter.
    Placeholder,
    /// Numbered `$1` or `?1` parameter.
    IndexedParam(usize),
    // Operators
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Concat,
    Arrow,
    DoubleArrow,
    AtGt,
    // Punctuation
    LParen,
    RParen,
    Comma,
    Semicolon,
    Dot,
    Eof,
}

impl TokenKind {
    /// Returns the text of an unquoted identifier token for case-insensitive contextual matching.
    #[inline]
    pub fn as_ident_ci(&self) -> Option<&str> {
        match self {
            Self::Ident {
                name,
                quoted: false,
            } => Some(name.as_str()),
            _ => None,
        }
    }
}

/// A lexical token paired with its starting source [`Span`].
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    #[inline]
    fn span(&self) -> Span {
        Span::new(self.line, self.col)
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    #[inline]
    fn peek_at(&self, offset: usize) -> Option<u8> {
        self.bytes.get(self.pos + offset).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    /// Advances over a valid UTF-8 character starting at `self.pos`, updating line/col.
    fn bump_char(&mut self) -> Option<char> {
        let ch = self.src[self.pos..].chars().next()?;
        self.pos += ch.len_utf8();
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_ws_and_comments(&mut self) -> Result<(), SqlError> {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\r' | b'\n') => {
                    self.bump();
                }
                Some(b'-') if self.peek_at(1) == Some(b'-') => {
                    self.bump();
                    self.bump();
                    // SIMD jump directly to the end of the line comment (`\n`).
                    let nl = dinkydb_hw::scan_byte(self.bytes, b'\n', self.pos);
                    self.col += self.src[self.pos..nl].chars().count();
                    self.pos = nl;
                }
                Some(b'/') if self.peek_at(1) == Some(b'*') => {
                    let start = self.span();
                    self.bump();
                    self.bump();
                    let mut closed = false;
                    while let Some(ch) = self.bump_char() {
                        if ch == '*' && self.peek() == Some(b'/') {
                            self.bump();
                            closed = true;
                            break;
                        }
                    }
                    if !closed {
                        return Err(SqlError::lex(start, "unterminated block comment"));
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn lex_string(&mut self) -> Result<String, SqlError> {
        let start = self.span();
        self.bump(); // opening '\''
                     // SIMD fast path: scan directly to closing '\'' or '\n' (single slice copy for unescaped single-line strings).
        let body_start = self.pos;
        let hit = dinkydb_hw::scan_any2(self.bytes, b'\'', b'\n', body_start);
        if hit < self.bytes.len()
            && self.bytes[hit] == b'\''
            && self.bytes.get(hit + 1) != Some(&b'\'')
        {
            let slice = &self.src[body_start..hit];
            self.col += if slice.is_ascii() {
                slice.len() + 1
            } else {
                slice.chars().count() + 1
            };
            self.pos = hit + 1;
            return Ok(slice.to_owned());
        }
        let mut out = String::new();
        while let Some(ch) = self.bump_char() {
            if ch == '\'' {
                if self.peek() == Some(b'\'') {
                    self.bump();
                    out.push('\'');
                } else {
                    return Ok(out);
                }
            } else {
                out.push(ch);
            }
        }
        Err(SqlError::lex(start, "unterminated string literal"))
    }

    fn lex_quoted_ident(&mut self, quote: u8) -> Result<String, SqlError> {
        let start = self.span();
        self.bump(); // opening quote
        let body_start = self.pos;
        let hit = dinkydb_hw::scan_any2(self.bytes, quote, b'\n', body_start);
        if hit < self.bytes.len()
            && self.bytes[hit] == quote
            && self.bytes.get(hit + 1) != Some(&quote)
        {
            let slice = &self.src[body_start..hit];
            if slice.is_empty() {
                return Err(SqlError::lex(start, "empty quoted identifier"));
            }
            self.col += if slice.is_ascii() {
                slice.len() + 1
            } else {
                slice.chars().count() + 1
            };
            self.pos = hit + 1;
            return Ok(slice.to_owned());
        }
        let mut out = String::new();
        let qch = quote as char;
        while let Some(ch) = self.bump_char() {
            if ch == qch {
                if self.peek() == Some(quote) {
                    self.bump();
                    out.push(qch);
                } else {
                    if out.is_empty() {
                        return Err(SqlError::lex(start, "empty quoted identifier"));
                    }
                    return Ok(out);
                }
            } else {
                out.push(ch);
            }
        }
        Err(SqlError::lex(start, "unterminated quoted identifier"))
    }

    fn lex_hex_blob(&mut self) -> Result<Vec<u8>, SqlError> {
        let start = self.span();
        self.bump(); // 'X' or 'x'
        self.bump(); // '\''
        let mut hex = Vec::new();
        let mut closed = false;
        while let Some(b) = self.bump() {
            if b == b'\'' {
                closed = true;
                break;
            }
            if b.is_ascii_hexdigit() {
                hex.push(b);
            } else if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                continue;
            } else {
                return Err(SqlError::lex(
                    start,
                    format!("invalid hex digit '{}' in blob literal", b as char),
                ));
            }
        }
        if !closed {
            return Err(SqlError::lex(start, "unterminated hex blob literal"));
        }
        if hex.len() % 2 != 0 {
            return Err(SqlError::lex(
                start,
                "hex blob literal must have an even number of digits",
            ));
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        for &[hi_b, lo_b] in hex.as_chunks::<2>().0 {
            let hi = hex_val(hi_b);
            let lo = hex_val(lo_b);
            out.push((hi << 4) | lo);
        }
        Ok(out)
    }

    fn lex_number(&mut self) -> Result<TokenKind, SqlError> {
        let start = self.span();
        let begin = self.pos;
        let mut is_float = false;

        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
        if self.peek() == Some(b'.') && matches!(self.peek_at(1), Some(b'0'..=b'9')) {
            is_float = true;
            self.bump(); // '.'
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.bump();
            }
            if self.pos == exp_start {
                return Err(SqlError::lex(start, "invalid exponent in numeric literal"));
            }
        }

        // Guard against malformed trailing identifier chars like `123abc`.
        if matches!(self.peek(), Some(b'a'..=b'z' | b'A'..=b'Z' | b'_')) {
            return Err(SqlError::lex(start, "invalid suffix in numeric literal"));
        }

        let raw = &self.src[begin..self.pos];
        if is_float {
            let val = raw
                .parse::<f64>()
                .map_err(|e| SqlError::lex(start, format!("invalid float literal '{raw}': {e}")))?;
            Ok(TokenKind::Float(val))
        } else {
            let val = raw.parse::<i64>().map_err(|e| {
                SqlError::lex(start, format!("invalid integer literal '{raw}': {e}"))
            })?;
            Ok(TokenKind::Int(val))
        }
    }

    fn lex_ident_or_keyword(&mut self) -> TokenKind {
        let begin = self.pos;
        while matches!(
            self.peek(),
            Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_')
        ) {
            self.bump();
        }
        let raw = &self.src[begin..self.pos];
        if let Some(kw) = Keyword::from_ident(raw) {
            TokenKind::Keyword(kw)
        } else {
            TokenKind::Ident {
                name: raw.to_string(),
                quoted: false,
            }
        }
    }

    fn lex_indexed_param(&mut self, prefix: u8) -> Result<TokenKind, SqlError> {
        let start = self.span();
        self.bump(); // '$' or '?'
        let begin = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.bump();
        }
        if self.pos == begin {
            if prefix == b'?' {
                return Ok(TokenKind::Placeholder);
            }
            return Err(SqlError::lex(start, "expected parameter index after '$'"));
        }
        let raw = &self.src[begin..self.pos];
        let idx = raw
            .parse::<usize>()
            .map_err(|e| SqlError::lex(start, format!("invalid parameter index '{raw}': {e}")))?;
        if idx == 0 {
            return Err(SqlError::lex(start, "parameter index must be >= 1"));
        }
        Ok(TokenKind::IndexedParam(idx))
    }

    fn next_token_with_offsets(&mut self) -> Result<(Token, usize, usize), SqlError> {
        self.skip_ws_and_comments()?;
        let start = self.pos;
        let span = self.span();
        let Some(b) = self.peek() else {
            return Ok((
                Token {
                    kind: TokenKind::Eof,
                    span,
                },
                start,
                start,
            ));
        };

        let kind = match b {
            b'(' => {
                self.bump();
                TokenKind::LParen
            }
            b')' => {
                self.bump();
                TokenKind::RParen
            }
            b',' => {
                self.bump();
                TokenKind::Comma
            }
            b';' => {
                self.bump();
                TokenKind::Semicolon
            }
            b'.' => {
                if matches!(self.peek_at(1), Some(b'0'..=b'9')) {
                    let begin = self.pos;
                    self.bump(); // '.'
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.bump();
                    }
                    if matches!(self.peek(), Some(b'e' | b'E')) {
                        self.bump();
                        if matches!(self.peek(), Some(b'+' | b'-')) {
                            self.bump();
                        }
                        let exp_start = self.pos;
                        while matches!(self.peek(), Some(b'0'..=b'9')) {
                            self.bump();
                        }
                        if self.pos == exp_start {
                            return Err(SqlError::lex(span, "invalid exponent in float literal"));
                        }
                    }
                    let raw = &self.src[begin..self.pos];
                    let val = raw.parse::<f64>().map_err(|e| {
                        SqlError::lex(span, format!("invalid float literal '{raw}': {e}"))
                    })?;
                    TokenKind::Float(val)
                } else {
                    self.bump();
                    TokenKind::Dot
                }
            }
            b'+' => {
                self.bump();
                TokenKind::Plus
            }
            b'-' => {
                self.bump();
                if self.peek() == Some(b'>') {
                    self.bump();
                    if self.peek() == Some(b'>') {
                        self.bump();
                        TokenKind::DoubleArrow
                    } else {
                        TokenKind::Arrow
                    }
                } else {
                    TokenKind::Minus
                }
            }
            b'@' => {
                self.bump();
                if self.peek() == Some(b'>') {
                    self.bump();
                    TokenKind::AtGt
                } else {
                    return Err(SqlError::lex(
                        span,
                        "unexpected character '@' (expected '@>')",
                    ));
                }
            }
            b'*' => {
                self.bump();
                TokenKind::Star
            }
            b'/' => {
                self.bump();
                TokenKind::Slash
            }
            b'%' => {
                self.bump();
                TokenKind::Percent
            }
            b'=' => {
                self.bump();
                TokenKind::Eq
            }
            b'!' => {
                self.bump();
                if self.peek() == Some(b'=') {
                    self.bump();
                    TokenKind::NotEq
                } else {
                    return Err(SqlError::lex(
                        span,
                        "unexpected character '!' (expected '!=')",
                    ));
                }
            }
            b'<' => {
                self.bump();
                match self.peek() {
                    Some(b'=') => {
                        self.bump();
                        TokenKind::LtEq
                    }
                    Some(b'>') => {
                        self.bump();
                        TokenKind::NotEq
                    }
                    _ => TokenKind::Lt,
                }
            }
            b'>' => {
                self.bump();
                if self.peek() == Some(b'=') {
                    self.bump();
                    TokenKind::GtEq
                } else {
                    TokenKind::Gt
                }
            }
            b'|' => {
                self.bump();
                if self.peek() == Some(b'|') {
                    self.bump();
                    TokenKind::Concat
                } else {
                    return Err(SqlError::lex(
                        span,
                        "unexpected character '|' (expected '||')",
                    ));
                }
            }
            b'\'' => TokenKind::String(self.lex_string()?),
            b'"' => TokenKind::Ident {
                name: self.lex_quoted_ident(b'"')?,
                quoted: true,
            },
            b'`' => TokenKind::Ident {
                name: self.lex_quoted_ident(b'`')?,
                quoted: true,
            },
            b'?' => self.lex_indexed_param(b'?')?,
            b'$' => self.lex_indexed_param(b'$')?,
            b'X' | b'x' if self.peek_at(1) == Some(b'\'') => TokenKind::Blob(self.lex_hex_blob()?),
            b'0'..=b'9' => self.lex_number()?,
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => self.lex_ident_or_keyword(),
            _ => {
                let ch = self.bump_char().unwrap_or('?');
                return Err(SqlError::lex(span, format!("unexpected character '{ch}'")));
            }
        };

        let end = self.pos;
        Ok((Token { kind, span }, start, end))
    }
}

#[inline]
const fn hex_val(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Tokenizes a SQL string into `(Token, start_byte, end_byte)` tuples terminated by `Eof`.
pub(crate) fn tokenize_with_offsets(input: &str) -> Result<Vec<(Token, usize, usize)>, SqlError> {
    let mut lexer = Lexer::new(input);
    let mut tokens = Vec::new();
    loop {
        let item = lexer.next_token_with_offsets()?;
        let is_eof = item.0.kind == TokenKind::Eof;
        tokens.push(item);
        if is_eof {
            break;
        }
    }
    Ok(tokens)
}

/// Tokenizes a SQL string into a sequence of [`Token`]s terminated by [`TokenKind::Eof`].
pub fn tokenize(input: &str) -> Result<Vec<Token>, SqlError> {
    Ok(tokenize_with_offsets(input)?
        .into_iter()
        .map(|(tok, _, _)| tok)
        .collect())
}
