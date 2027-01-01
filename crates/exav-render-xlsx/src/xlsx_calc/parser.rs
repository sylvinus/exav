// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! precedence-climbing (pratt) parser: tokens -> `Expr` ast. never panics;
//! malformed input yields a positioned `ParseError`, nesting is depth-capped.

use crate::xlsx_model::{CellProvider, CellRange, CellRef, CellValue, ErrorValue, SheetId};

use crate::xlsx_calc::lexer::{
    ParseError, SheetSpan, TokKind, Token, lex, lex_for_evaluation, lex_for_rewrite,
    lex_released_definition,
};
use crate::xlsx_calc::{ColumnRange, RowRange, TableSpec};

/// maximum expression nesting depth before we bail with a `ParseError`.
pub const MAX_DEPTH: usize = 100;

/// unary prefix binding power; higher than `^`'s left power (9) because excel
/// binds unary minus tighter than exponent: `-2^2 = 4`.
const UNARY_BP: u8 = 10;

/// cells one `{...}` constant may hold.
const MAX_ARRAY_LITERAL_CELLS: usize = 8192;

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Number(f64),
    /// a value spliced in by array evaluation; the parser never produces one.
    Literal(CellValue),
    /// a `{1,2;3,4}` constant, row-major with uniform row width.
    ArrayLiteral {
        cols: usize,
        values: Vec<Expr>,
    },
    Text(String),
    Bool(bool),
    Error(ErrorValue),
    Ref {
        sheet: Option<String>,
        cell: CellRef,
    },
    Range {
        sheet: Option<String>,
        range: CellRange,
    },
    ColumnRange {
        sheet: Option<String>,
        range: ColumnRange,
    },
    RowRange {
        sheet: Option<String>,
        range: RowRange,
    },
    /// `Table[Col]`: a structured reference, resolved against the workbook's
    /// table parts at evaluation time.
    TableRef {
        table: String,
        spec: TableSpec,
    },
    Name {
        scope: Option<String>,
        name: String,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
    },
    Binary {
        op: BinaryOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
    },
    Percent(Box<Expr>),
    /// `A1:INDEX(..)`: excel's range operator between two references. the
    /// rectangle is the bounding box of both ends, resolved at evaluation
    /// time because an end may be a function.
    RangeJoin {
        start: Box<Expr>,
        end: Box<Expr>,
    },
    FuncCall {
        name: String,
        /// resolved builtin, bound once at parse time; `None` = unknown name.
        /// keep consistent with `name` — `Expr::func_call` does both.
        func: Option<crate::xlsx_calc::functions::Func>,
        args: Vec<Expr>,
    },
}

impl Expr {
    /// build a function call, interning the builtin binding from `name`.
    pub fn func_call(name: impl Into<String>, args: Vec<Expr>) -> Expr {
        let name = name.into();
        Expr::FuncCall {
            func: crate::xlsx_calc::functions::resolve(&name),
            name,
            args,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Plus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Pow,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

/// public entry point: parse a formula body (no leading `=`) into an ast.
pub fn parse_formula(src: &str) -> Result<Expr, ParseError> {
    parse_with_sheet_span(src, None)
}

#[doc(hidden)]
pub fn parse_formula_for_cell(
    src: &str,
    provider: &dyn CellProvider,
    owner: SheetId,
) -> Result<Expr, ParseError> {
    parse_with_sheet_span(
        src,
        Some(&|first, last| {
            provider.sheet_id(first).is_some()
                && provider.sheet_id(last).is_some()
                && provider.defined_name(owner, first).is_none()
        }),
    )
}

#[doc(hidden)]
pub fn parse_definition_for_cell(
    src: &str,
    provider: &dyn CellProvider,
    owner: SheetId,
) -> Result<Expr, ParseError> {
    parse_formula_for_cell(src, provider, owner).or_else(|_| parse_released_definition(src))
}

pub(crate) fn parse_with_sheet_span(
    src: &str,
    is_sheet_span: Option<&SheetSpan<'_>>,
) -> Result<Expr, ParseError> {
    parse_source(
        src,
        &lex_for_evaluation(src, is_sheet_span)?,
        ParseMode::Evaluation,
    )
}

#[doc(hidden)]
pub fn parse_formula_for_rewrite(src: &str) -> Result<Expr, ParseError> {
    parse_source(src, &lex_for_rewrite(src)?, ParseMode::Rewrite)
}

#[doc(hidden)]
pub fn is_formula_source(src: &str) -> bool {
    lex(src).is_ok_and(|tokens| parse_source(src, &tokens, ParseMode::FormulaSource).is_ok())
}

pub(crate) fn parse_released_definition(src: &str) -> Result<Expr, ParseError> {
    parse_source(src, &lex_released_definition(src)?, ParseMode::Evaluation)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParseMode {
    Evaluation,
    Rewrite,
    FormulaSource,
}

fn parse_source(src: &str, tokens: &[Token], mode: ParseMode) -> Result<Expr, ParseError> {
    if tokens.is_empty() {
        return Err(ParseError::new(0, "empty formula"));
    }
    let mut p = Parser {
        tokens,
        pos: 0,
        source: src,
        mode,
    };
    let expr = p.expr_bp(0, 0)?;
    if let Some(tok) = p.peek() {
        return Err(ParseError::new(tok.start, "unexpected trailing token"));
    }
    Ok(expr.expr)
}

struct ParsedExpr {
    expr: Expr,
    depth: usize,
}

impl ParsedExpr {
    fn leaf(expr: Expr) -> Self {
        Self { expr, depth: 1 }
    }
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    source: &'a str,
    mode: ParseMode,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn advance(&mut self) -> Option<&'a Token> {
        let t = self.tokens.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    /// byte offset for error reporting at the current position (or end).
    fn here(&self) -> usize {
        self.peek().map(|t| t.start).unwrap_or(self.source.len())
    }

    fn expect(&mut self, want: &TokKind, what: &str) -> Result<(), ParseError> {
        match self.peek() {
            Some(t) if &t.kind == want => {
                self.advance();
                Ok(())
            }
            _ => Err(ParseError::new(self.here(), format!("expected {what}"))),
        }
    }

    fn expr_bp(&mut self, min_bp: u8, depth: usize) -> Result<ParsedExpr, ParseError> {
        if depth > MAX_DEPTH {
            return Err(ParseError::new(self.here(), "formula nesting too deep"));
        }
        let mut lhs = self.prefix(depth)?;
        while let Some((op, l_bp, r_bp)) = self.peek().and_then(|t| infix_binding_power(&t.kind)) {
            if l_bp < min_bp {
                break;
            }
            self.advance();
            let rhs = self.expr_bp(r_bp, depth + 1)?;
            let ast_depth = lhs.depth.max(rhs.depth) + 1;
            self.validate_ast_depth(ast_depth)?;
            lhs = ParsedExpr {
                expr: Expr::Binary {
                    op,
                    lhs: Box::new(lhs.expr),
                    rhs: Box::new(rhs.expr),
                },
                depth: ast_depth,
            };
        }
        Ok(lhs)
    }

    fn prefix(&mut self, depth: usize) -> Result<ParsedExpr, ParseError> {
        match self.peek().map(|t| &t.kind) {
            Some(TokKind::Minus) => {
                self.advance();
                let expr = self.expr_bp(UNARY_BP, depth + 1)?;
                let ast_depth = expr.depth + 1;
                self.validate_ast_depth(ast_depth)?;
                Ok(ParsedExpr {
                    expr: Expr::Unary {
                        op: UnaryOp::Neg,
                        expr: Box::new(expr.expr),
                    },
                    depth: ast_depth,
                })
            }
            Some(TokKind::Plus) => {
                self.advance();
                let expr = self.expr_bp(UNARY_BP, depth + 1)?;
                let ast_depth = expr.depth + 1;
                self.validate_ast_depth(ast_depth)?;
                Ok(ParsedExpr {
                    expr: Expr::Unary {
                        op: UnaryOp::Plus,
                        expr: Box::new(expr.expr),
                    },
                    depth: ast_depth,
                })
            }
            _ => self.range_join(depth),
        }
    }

    /// `:` joins two references and binds tighter than every other operator.
    /// a bare name is not accepted as an end, which keeps malformed ranges
    /// like `A:B1` the parse error they have always been.
    fn range_join(&mut self, depth: usize) -> Result<ParsedExpr, ParseError> {
        let mut lhs = self.postfix(depth)?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::Colon)) {
            let pos = self.here();
            self.advance();
            let rhs = self.postfix(depth + 1)?;
            if !reference_operand(&lhs.expr, self.mode) || !reference_operand(&rhs.expr, self.mode)
            {
                return Err(ParseError::new(pos, "':' joins two references"));
            }
            let ast_depth = lhs.depth.max(rhs.depth) + 1;
            self.validate_ast_depth(ast_depth)?;
            lhs = ParsedExpr {
                expr: Expr::RangeJoin {
                    start: Box::new(lhs.expr),
                    end: Box::new(rhs.expr),
                },
                depth: ast_depth,
            };
        }
        if matches!(self.peek().map(|t| &t.kind), Some(TokKind::Intersection)) {
            return Err(ParseError::new(
                self.here(),
                "reference intersection is unsupported",
            ));
        }
        Ok(lhs)
    }

    /// an atom followed by any number of `%` postfixes.
    fn postfix(&mut self, depth: usize) -> Result<ParsedExpr, ParseError> {
        let mut expr = self.atom(depth)?;
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::Percent)) {
            self.advance();
            let ast_depth = expr.depth + 1;
            self.validate_ast_depth(ast_depth)?;
            expr = ParsedExpr {
                expr: Expr::Percent(Box::new(expr.expr)),
                depth: ast_depth,
            };
        }
        Ok(expr)
    }

    fn atom(&mut self, depth: usize) -> Result<ParsedExpr, ParseError> {
        let pos = self.here();
        let Some(tok) = self.advance() else {
            return Err(ParseError::new(pos, "unexpected end of formula"));
        };
        let kind = match tok.kind.clone() {
            TokKind::ExternalRef(reference) => self.external_reference(*reference, tok)?,
            other => other,
        };
        match kind {
            TokKind::Num(n) => Ok(ParsedExpr::leaf(Expr::Number(n))),
            TokKind::Str(s) => Ok(ParsedExpr::leaf(Expr::Text(s))),
            TokKind::Bool(b) => Ok(ParsedExpr::leaf(Expr::Bool(b))),
            TokKind::ErrLit(e) => Ok(ParsedExpr::leaf(Expr::Error(e))),
            TokKind::Ref { sheet, cell } => Ok(ParsedExpr::leaf(Expr::Ref { sheet, cell })),
            TokKind::Range { sheet, range } => Ok(ParsedExpr::leaf(Expr::Range { sheet, range })),
            TokKind::ColumnRange { sheet, range } => {
                Ok(ParsedExpr::leaf(Expr::ColumnRange { sheet, range }))
            }
            TokKind::RowRange { sheet, range } => {
                Ok(ParsedExpr::leaf(Expr::RowRange { sheet, range }))
            }
            TokKind::TableRef {
                sheet: None,
                table,
                spec,
            } if !table.is_empty() => Ok(ParsedExpr::leaf(Expr::TableRef { table, spec })),
            TokKind::TableRef { sheet: Some(_), .. } => Err(ParseError::new(
                pos,
                "sheet-qualified structured references are unsupported",
            )),
            TokKind::TableRef { .. } => Err(ParseError::new(
                pos,
                "local structured references are unsupported",
            )),
            TokKind::ThreeDRef { .. } => {
                Err(ParseError::new(pos, "3-D references are unsupported"))
            }
            TokKind::Intersection => Err(ParseError::new(
                pos,
                "reference intersection is unsupported",
            )),
            TokKind::LParen => {
                let start = self.here();
                let mut inner = self.expr_bp(0, depth + 1)?;
                if matches!(self.peek().map(|t| &t.kind), Some(TokKind::Comma)) {
                    return self.union(start, inner, depth);
                }
                self.expect(&TokKind::RParen, "')'")?;
                if self.mode == ParseMode::Rewrite {
                    inner.expr = Expr::func_call("", vec![inner.expr]);
                }
                Ok(inner)
            }
            TokKind::LBrace => self.array_literal(depth),
            TokKind::Ident(name)
                if matches!(self.peek().map(|token| &token.kind), Some(TokKind::LParen)) =>
            {
                self.func_call(name, depth)
            }
            TokKind::Ident(name) => Ok(ParsedExpr::leaf(Expr::Name { scope: None, name })),
            TokKind::Name { scope, name }
                if matches!(self.peek().map(|token| &token.kind), Some(TokKind::LParen)) =>
            {
                let qualified = format!("{}{name}", crate::xlsx_calc::printer::sheet_prefix(&scope));
                self.func_call(qualified, depth)
            }
            TokKind::Name { scope, name } => Ok(ParsedExpr::leaf(Expr::Name { scope, name })),
            other => Err(ParseError::new(pos, format!("unexpected token {other:?}"))),
        }
    }

    fn external_reference(&self, kind: TokKind, token: &Token) -> Result<TokKind, ParseError> {
        let pos = token.start;
        let err = || ParseError::new(pos, "external references are unsupported");
        if self.source[pos..].starts_with('\'') {
            return Ok(kind);
        }
        if self.mode != ParseMode::FormulaSource
            || !crate::xlsx_calc::deps::names_other_workbook(&self.source[pos..])
        {
            return Err(err());
        }
        match kind {
            TokKind::Name {
                scope: None,
                ref name,
            } if CellRef::parse_a1(&name.to_ascii_uppercase()).is_ok()
                || !name.starts_with(|ch: char| ch.is_alphabetic() || matches!(ch, '_' | '\\'))
                || self.source[token.end..]
                    .trim_start()
                    .starts_with(['!', ':', '(']) =>
            {
                Err(err())
            }
            TokKind::TableRef { table, spec, .. } => Ok(TokKind::TableRef {
                sheet: None,
                table,
                spec,
            }),
            other => Ok(other),
        }
    }

    /// `{1,2;3,4}`: `,` separates columns, `;` rows, every row the same width.
    fn array_literal(&mut self, depth: usize) -> Result<ParsedExpr, ParseError> {
        let mut values: Vec<ParsedExpr> = Vec::new();
        let mut cols = 0usize;
        let mut row = 0usize;
        loop {
            values.push(self.expr_bp(0, depth + 1)?);
            row += 1;
            if values.len() > MAX_ARRAY_LITERAL_CELLS {
                return Err(ParseError::new(self.here(), "array constant too large"));
            }
            match self.peek().map(|t| &t.kind) {
                Some(TokKind::Comma) => {
                    self.advance();
                }
                Some(TokKind::Semicolon) | Some(TokKind::RBrace) => {
                    if cols == 0 {
                        cols = row;
                    } else if cols != row {
                        return Err(ParseError::new(self.here(), "ragged array constant"));
                    }
                    row = 0;
                    let done = matches!(self.peek().map(|t| &t.kind), Some(TokKind::RBrace));
                    self.advance();
                    if done {
                        break;
                    }
                }
                _ => return Err(ParseError::new(self.here(), "expected ',', ';' or '}'")),
            }
        }
        let ast_depth = values.iter().map(|value| value.depth).max().unwrap_or(0) + 1;
        self.validate_ast_depth(ast_depth)?;
        Ok(ParsedExpr {
            expr: Expr::ArrayLiteral {
                cols,
                values: values.into_iter().map(|value| value.expr).collect(),
            },
            depth: ast_depth,
        })
    }

    /// `(A1:B2,D4)`: a `,` inside parentheses is excel's union operator, so
    /// the group is one reference made of several areas. it is a call to the
    /// internal union builtin, whose name no formula can spell.
    fn union(
        &mut self,
        start: usize,
        first: ParsedExpr,
        depth: usize,
    ) -> Result<ParsedExpr, ParseError> {
        if !union_member(&first.expr) {
            return Err(ParseError::new(start, "',' joins references"));
        }
        let mut members = vec![first];
        while matches!(self.peek().map(|t| &t.kind), Some(TokKind::Comma)) {
            self.advance();
            let pos = self.here();
            let member = self.expr_bp(0, depth + 1)?;
            if !union_member(&member.expr) {
                return Err(ParseError::new(pos, "',' joins references"));
            }
            members.push(member);
        }
        self.expect(&TokKind::RParen, "')'")?;
        let ast_depth = members.iter().map(|member| member.depth).max().unwrap_or(0) + 1;
        self.validate_ast_depth(ast_depth)?;
        Ok(ParsedExpr {
            expr: Expr::func_call(
                crate::xlsx_calc::functions::UNION_NAME,
                members.into_iter().map(|member| member.expr).collect(),
            ),
            depth: ast_depth,
        })
    }

    fn func_call(&mut self, name: String, depth: usize) -> Result<ParsedExpr, ParseError> {
        let func = crate::xlsx_calc::functions::resolve(&name);
        self.expect(&TokKind::LParen, "'(' after function name")?;
        let mut args = Vec::new();
        if matches!(self.peek().map(|t| &t.kind), Some(TokKind::RParen)) {
            self.advance();
            return Ok(ParsedExpr::leaf(Expr::FuncCall {
                name,
                func,
                args: Vec::new(),
            }));
        }
        loop {
            // an omitted argument is an empty value, as excel reads `INDEX(a,,1)`
            if matches!(
                self.peek().map(|t| &t.kind),
                Some(TokKind::Comma | TokKind::RParen)
            ) {
                args.push(ParsedExpr::leaf(Expr::Literal(CellValue::Empty)));
            } else {
                args.push(self.expr_bp(0, depth + 1)?);
            }
            match self.peek().map(|t| &t.kind) {
                Some(TokKind::Comma) => {
                    self.advance();
                }
                Some(TokKind::RParen) => {
                    self.advance();
                    break;
                }
                _ => return Err(ParseError::new(self.here(), "expected ',' or ')'")),
            }
        }
        let ast_depth = args.iter().map(|arg| arg.depth).max().unwrap_or(0) + 1;
        self.validate_ast_depth(ast_depth)?;
        Ok(ParsedExpr {
            expr: Expr::FuncCall {
                name,
                func,
                args: args.into_iter().map(|arg| arg.expr).collect(),
            },
            depth: ast_depth,
        })
    }

    fn validate_ast_depth(&self, depth: usize) -> Result<(), ParseError> {
        if depth > MAX_DEPTH {
            Err(ParseError::new(self.here(), "formula nesting too deep"))
        } else {
            Ok(())
        }
    }
}

fn ungroup(mut expr: &Expr) -> &Expr {
    while let Expr::FuncCall { name, args, .. } = expr
        && name.is_empty()
        && let [inner] = args.as_slice()
    {
        expr = inner;
    }
    expr
}

/// what `:` accepts as an end: something that already designates cells, a
/// call that may resolve to one, or the `#REF!` excel leaves behind when a
/// deletion takes an end away.
fn reference_operand(expr: &Expr, mode: ParseMode) -> bool {
    let expr = ungroup(expr);
    if let Expr::Name { name, .. } = expr {
        return !address_shaped(name);
    }
    if matches!(expr, Expr::RowRange { sheet: Some(_), .. }) {
        return mode != ParseMode::Evaluation;
    }
    matches!(
        expr,
        Expr::Ref { .. }
            | Expr::Range { .. }
            | Expr::ColumnRange { .. }
            | Expr::TableRef { .. }
            | Expr::FuncCall { .. }
            | Expr::RangeJoin { .. }
            | Expr::Error(_)
    )
}

/// what a union accepts as a member: anything that designates cells, or may
/// once evaluated.
fn union_member(expr: &Expr) -> bool {
    matches!(
        ungroup(expr),
        Expr::Ref { .. }
            | Expr::Range { .. }
            | Expr::ColumnRange { .. }
            | Expr::RowRange { .. }
            | Expr::TableRef { .. }
            | Expr::Name { .. }
            | Expr::FuncCall { .. }
            | Expr::RangeJoin { .. }
            | Expr::Error(_)
    )
}

/// a name excel would read as part of an address instead — a bare column
/// like `A`, or a row number — is not an end for `:`. that is what keeps
/// `A:B1` and `XFE:XFF` the parse errors they have always been, while a
/// name a formula really binds, like a `LAMBDA` parameter, is an end.
fn address_shaped(name: &str) -> bool {
    let bare = name.trim_matches('$');
    bare.is_empty()
        || bare.bytes().all(|byte| byte.is_ascii_alphabetic())
        || bare.bytes().all(|byte| byte.is_ascii_digit())
}

/// left/right binding powers for infix operators; `None` for non-operators.
/// left-assoc operators use `l < r`; equal precedence stops the climb.
fn infix_binding_power(kind: &TokKind) -> Option<(BinaryOp, u8, u8)> {
    Some(match kind {
        TokKind::Eq => (BinaryOp::Eq, 1, 2),
        TokKind::Ne => (BinaryOp::Ne, 1, 2),
        TokKind::Lt => (BinaryOp::Lt, 1, 2),
        TokKind::Le => (BinaryOp::Le, 1, 2),
        TokKind::Gt => (BinaryOp::Gt, 1, 2),
        TokKind::Ge => (BinaryOp::Ge, 1, 2),
        TokKind::Amp => (BinaryOp::Concat, 3, 4),
        TokKind::Plus => (BinaryOp::Add, 5, 6),
        TokKind::Minus => (BinaryOp::Sub, 5, 6),
        TokKind::Star => (BinaryOp::Mul, 7, 8),
        TokKind::Slash => (BinaryOp::Div, 7, 8),
        TokKind::Caret => (BinaryOp::Pow, 9, 10),
        _ => return None,
    })
}

