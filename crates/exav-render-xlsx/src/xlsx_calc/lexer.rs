// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! formula lexer: turns source (without the leading `=`) into position-tagged
//! tokens, resolving reference/range/sheet disambiguation.

use std::fmt;

pub(crate) use crate::xlsx_model::sheet_qualifier::can_start_span as is_unquoted_sheet;
use crate::xlsx_model::sheet_qualifier::{is_path_qualifier, parse_sheet_token};
use crate::xlsx_model::{CellRange, CellRef, ErrorValue};

use crate::xlsx_calc::reference::{MAX_TABLE_SPEC_ITEMS, column, row};
use crate::xlsx_calc::{ColumnRange, RowRange, TableBand, TableSpec};

pub const MAX_TOKENS: usize = 10_000;
pub const MAX_FORMULA_BYTES: usize = 32_768;
#[doc(hidden)]
pub const MAX_FORMULA_CHARS: usize = 8192;
const TABLE_ESCAPE_CHARS: &[char] = &['[', ']', '#', '@', '\''];
/// how many significant digits of a number literal excel keeps; the rest
/// read as zeros.
const LITERAL_DIGITS: usize = 15;
/// the smallest literal excel refuses; 9.99999999999999E+307 is the largest
/// it accepts.
const LITERAL_LIMIT: f64 = 1e308;
/// the smallest nonzero literal excel is known to accept: 1E-309 is taken
/// and 1E-310 refused; where between the two the boundary lies is not known.
const LITERAL_SMALLEST: f64 = 1e-309;

/// a literal's value inside excel's range: past either end there is none,
/// and one below the smallest normal double reads as 0, as Excel rewrites it.
fn literal_in_range(value: f64) -> Option<f64> {
    if value >= LITERAL_LIMIT || (value != 0.0 && value < LITERAL_SMALLEST) {
        return None;
    }
    Some(if value < f64::MIN_POSITIVE {
        0.0
    } else {
        value
    })
}

/// a number literal as excel reads it: digits past the fifteenth significant
/// one become zeros before the text is converted.
fn literal_value(text: &str) -> Option<f64> {
    let split = text.find(['e', 'E']).unwrap_or(text.len());
    let (mantissa, exponent) = text.split_at(split);
    let mut kept = String::with_capacity(text.len());
    let mut significant = 0;
    for c in mantissa.chars() {
        if c.is_ascii_digit() && (significant > 0 || c != '0') {
            significant += 1;
            kept.push(if significant > LITERAL_DIGITS { '0' } else { c });
        } else {
            kept.push(c);
        }
    }
    kept.push_str(exponent);
    kept.parse().ok()
}

/// a positioned lexer/parser error, the single error type of `parse_formula`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// byte offset into the source where the problem starts.
    pub pos: usize,
    pub message: String,
}

impl ParseError {
    pub fn new(pos: usize, message: impl Into<String>) -> Self {
        Self {
            pos,
            message: message.into(),
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "formula error at {}: {}", self.pos, self.message)
    }
}

impl std::error::Error for ParseError {}

/// error literals recognized in formulas, longest-unambiguous set from the spec.
const ERROR_LITERALS: &[(&str, ErrorValue)] = &[
    ("#DIV/0!", ErrorValue::Div0),
    ("#N/A", ErrorValue::NA),
    ("#NAME?", ErrorValue::Name),
    ("#NULL!", ErrorValue::Null),
    ("#NUM!", ErrorValue::Num),
    ("#REF!", ErrorValue::Ref),
    ("#VALUE!", ErrorValue::Value),
    ("#SPILL!", ErrorValue::Spill),
    ("#CALC!", ErrorValue::Calc),
];

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokKind,
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokKind {
    Num(f64),
    Str(String),
    Bool(bool),
    ErrLit(ErrorValue),
    /// a bare word that is not a bool/ref — a function name or defined name.
    Ident(String),
    Name {
        scope: Option<String>,
        name: String,
    },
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
    TableRef {
        sheet: Option<String>,
        table: String,
        spec: TableSpec,
    },
    ThreeDRef {
        first: String,
        last: String,
        target: Box<TokKind>,
    },
    ExternalRef(Box<TokKind>),
    Intersection,
    Plus,
    Minus,
    Star,
    Slash,
    Caret,
    Amp,
    Percent,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    LParen,
    RParen,
    Comma,
    /// the range operator between two references, as in `A1:INDEX(..)`.
    /// a literal `A1:B2` is one `Range` token and never reaches here.
    Colon,
    LBrace,
    RBrace,
    Semicolon,
}

/// tokenize a formula source string.
pub fn lex(input: &str) -> Result<Vec<Token>, ParseError> {
    lex_with_range_names(input, is_formula_parameter)
}

/// Tokenize with caller-supplied names that can start a range join.
#[doc(hidden)]
pub fn lex_with_range_names(
    input: &str,
    is_range_name: impl Fn(&str) -> bool,
) -> Result<Vec<Token>, ParseError> {
    Lexer {
        input,
        pos: 0,
        table_refs: None,
        is_range_name: &is_range_name,
        is_sheet_span: None,
        evaluation_error: None,
        release_grammar: false,
    }
    .run()
}

pub(crate) type SheetSpan<'a> = dyn Fn(&str, &str) -> bool + 'a;

pub(crate) fn lex_for_evaluation(
    input: &str,
    is_sheet_span: Option<&SheetSpan<'_>>,
) -> Result<Vec<Token>, ParseError> {
    let mut error = None;
    let tokens = Lexer {
        input,
        pos: 0,
        table_refs: None,
        is_range_name: &is_formula_parameter,
        is_sheet_span,
        evaluation_error: Some(&mut error),
        release_grammar: false,
    }
    .run()?;
    error.map_or(Ok(tokens), Err)
}

pub(crate) fn lex_released_definition(input: &str) -> Result<Vec<Token>, ParseError> {
    Lexer {
        input,
        pos: 0,
        table_refs: None,
        is_range_name: &is_formula_parameter,
        is_sheet_span: None,
        evaluation_error: None,
        release_grammar: true,
    }
    .run()
}

fn is_formula_parameter(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(prefix, _)| prefix.eq_ignore_ascii_case("_xlpm"))
}

/// Tokenize formula text for rewrites.
pub fn lex_for_rewrite(input: &str) -> Result<Vec<Token>, ParseError> {
    lex(input)
}

#[doc(hidden)]
pub fn ensure_unambiguous_spaced_calls(input: &str, tokens: &[Token]) -> Result<(), ParseError> {
    check_spaced_calls(input, tokens, false)
}

#[doc(hidden)]
pub fn ensure_unambiguous_spaced_references(
    input: &str,
    tokens: &[Token],
) -> Result<(), ParseError> {
    check_spaced_calls(input, tokens, true)
}

fn check_spaced_calls(
    input: &str,
    tokens: &[Token],
    allow_numeric_call: bool,
) -> Result<(), ParseError> {
    for (index, paren) in tokens.iter().enumerate() {
        if paren.kind != TokKind::LParen || index == 0 {
            continue;
        }
        let previous = &tokens[index - 1];
        let reference = if previous.kind == TokKind::Intersection && index >= 2 {
            &tokens[index - 2]
        } else {
            previous
        };
        if reference.end == paren.start {
            continue;
        }
        let kind = match &reference.kind {
            TokKind::ThreeDRef { target, .. } => target.as_ref(),
            kind => kind,
        };
        if !matches!(
            kind,
            TokKind::Ref { .. } | TokKind::Range { .. } | TokKind::ColumnRange { .. }
        ) {
            continue;
        }
        let endpoint = input[reference.start..reference.end]
            .rsplit(['!', ':'])
            .next()
            .unwrap_or_default()
            .trim_start();
        let builtin = crate::xlsx_calc::functions::resolve(endpoint);
        if builtin.is_none() && !crate::xlsx_calc::array::is_array_builtin(endpoint) {
            continue;
        }
        let group = &tokens[index + 1..];
        if matches!(kind, TokKind::ColumnRange { .. })
            && looks_like_range_group(group, builtin == Some(crate::xlsx_calc::functions::Func::N))
        {
            continue;
        }
        if allow_numeric_call
            && matches!(reference.kind, TokKind::Ref { sheet: None, .. })
            && matches!(
                group,
                [
                    Token {
                        kind: TokKind::Num(_),
                        ..
                    },
                    Token {
                        kind: TokKind::RParen,
                        ..
                    },
                    ..
                ]
            )
        {
            continue;
        }
        return Err(ParseError::new(
            reference.start,
            "ambiguous spaced function call",
        ));
    }
    Ok(())
}

fn looks_like_range_group(tokens: &[Token], allow_union: bool) -> bool {
    if let [first, close, ..] = tokens
        && close.kind == TokKind::RParen
    {
        return matches!(
            first.kind,
            TokKind::Ref { .. }
                | TokKind::Range { .. }
                | TokKind::ColumnRange { .. }
                | TokKind::RowRange { .. }
        );
    }
    if !allow_union {
        return false;
    }
    let (pairs, _) = tokens.as_chunks::<2>();
    for [reference, separator] in pairs {
        if !matches!(
            reference.kind,
            TokKind::Range { .. } | TokKind::ColumnRange { .. } | TokKind::RowRange { .. }
        ) {
            return false;
        }
        match separator.kind {
            TokKind::Comma => {}
            TokKind::RParen => return true,
            _ => return false,
        }
    }
    false
}

#[doc(hidden)]
pub fn rewrite_table_column(
    input: &str,
    table: &str,
    sheet: &str,
    local: bool,
    old: &str,
    new: &str,
) -> Result<Option<String>, ParseError> {
    if !may_reference_table_column(input, table, local, old) {
        return Ok(None);
    }
    let table = table.to_lowercase();
    let sheet = sheet.to_lowercase();
    let old = old.to_lowercase();
    rewrite_table_columns(input, |scope, name, column| {
        let same_table = if name.is_empty() {
            local
        } else {
            name.to_lowercase() == table && scope.is_none_or(|scope| scope.to_lowercase() == sheet)
        };
        (same_table && column.to_lowercase() == old).then_some(new)
    })
}

#[doc(hidden)]
pub fn may_reference_table_column(input: &str, table: &str, local: bool, column: &str) -> bool {
    if !input.contains('[') {
        return false;
    }
    let table = format!("{}[", table.to_lowercase());
    let column = column.to_lowercase();
    let unescaped_column = column.replace('\'', "");
    let mut has_selector = false;
    let mut has_column = false;
    let mut candidate = |code: &str| {
        let folded = code.to_lowercase();
        has_selector |= if local {
            folded.contains('[')
        } else {
            folded.contains(&table)
        };
        has_column |=
            folded.contains(&column) || folded.replace('\'', "").contains(&unescaped_column);
        has_selector && has_column
    };
    if !input.contains('"') {
        return candidate(input);
    }
    let mut start = 0;
    let mut brackets = 0_usize;
    let mut quoted_sheet = false;
    let mut string = false;
    let mut chars = input.char_indices().peekable();
    while let Some((index, ch)) = chars.next() {
        match ch {
            '"' if brackets == 0 && !quoted_sheet => {
                if string {
                    if chars.next_if(|&(_, next)| next == '"').is_some() {
                        continue;
                    }
                    start = index + 1;
                } else if candidate(&input[start..index]) {
                    return true;
                }
                string = !string;
            }
            _ if string => {}
            '\'' if brackets > 0 => {
                chars.next();
            }
            '\'' => quoted_sheet = !quoted_sheet,
            _ if quoted_sheet => {}
            '[' => brackets += 1,
            ']' => brackets = brackets.saturating_sub(1),
            _ => {}
        }
    }
    !string && candidate(&input[start..])
}

#[doc(hidden)]
pub fn rewrite_table_columns<'a>(
    input: &str,
    caption: impl Fn(Option<&str>, &str, &str) -> Option<&'a str>,
) -> Result<Option<String>, ParseError> {
    let mut lexer = Lexer {
        input,
        pos: 0,
        table_refs: Some(Vec::new()),
        is_range_name: &is_formula_parameter,
        is_sheet_span: None,
        evaluation_error: None,
        release_grammar: false,
    };
    let tokens = lexer.run()?;
    let table_refs = lexer.table_refs.take().unwrap();
    let mut spans = Vec::new();
    let mut indices = 0..tokens.len();
    for TableRefRewrite {
        start,
        selector_start,
        columns,
    } in table_refs
    {
        let Some(index) = indices.find(|&index| tokens[index].start == start) else {
            continue;
        };
        let token = &tokens[index];
        let TokKind::TableRef { sheet, table, .. } = &token.kind else {
            continue;
        };
        for (column, span) in columns {
            if let Some(new) = caption(sheet.as_deref(), table, &column) {
                let prefix = &input[selector_start + 1..span.start];
                let needs_brackets = new
                    .chars()
                    .any(|ch| !(ch.is_alphabetic() || ch.is_ascii_digit() || ch == '_'));
                let bare = matches!(prefix, "" | "@");
                let span =
                    if !needs_brackets && matches!(prefix, "[" | "@[") && token.end == span.end + 2
                    {
                        span.start - 1..span.end + 1
                    } else {
                        span
                    };
                spans.push((span, new, bare && needs_brackets));
            }
        }
    }
    if spans.is_empty() {
        return Ok(None);
    }
    ensure_unambiguous_spaced_calls(input, &tokens)?;
    let mut chars = input.chars().count();
    for (span, new, bracket) in &spans {
        if !new.chars().all(|ch| {
            matches!(ch, '\t' | '\n' | '\r') || (ch >= ' ' && ch != '\u{fffe}' && ch != '\u{ffff}')
        }) {
            return Err(ParseError::new(
                span.start,
                "the new caption contains a character XML cannot carry in a formula",
            ));
        }
        chars -= input[span.clone()].chars().count();
        chars += new.chars().count()
            + new.matches(TABLE_ESCAPE_CHARS).count()
            + 2 * usize::from(*bracket);
    }
    if chars > MAX_FORMULA_CHARS {
        return Err(ParseError::new(
            0,
            format!("formula exceeds Excel's {MAX_FORMULA_CHARS}-character limit"),
        ));
    }
    let mut result = String::with_capacity(input.len());
    let mut cursor = 0;
    for (span, new, bracket) in spans {
        result.push_str(&input[cursor..span.start]);
        if bracket {
            result.push('[');
        }
        for ch in new.chars() {
            if TABLE_ESCAPE_CHARS.contains(&ch) {
                result.push('\'');
            }
            result.push(ch);
        }
        if bracket {
            result.push(']');
        }
        cursor = span.end;
    }
    result.push_str(&input[cursor..]);
    Ok(Some(result))
}

fn workbook_scope(scope: &str) -> Option<&str> {
    scope
        .split_once('[')
        .and_then(|(_, rest)| rest.split_once(']'))
        .filter(|(book, _)| !book.is_empty())
        .map(|(_, sheet)| sheet)
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '.' | '$' | '\\')
}

fn has_unquoted_sheet_chars(word: &str) -> bool {
    word.starts_with(|ch: char| ch.is_alphabetic() || ch == '_') && !word.contains(['$', '\\'])
}

fn is_reference(kind: &TokKind) -> bool {
    matches!(
        kind,
        TokKind::Ref { .. }
            | TokKind::Range { .. }
            | TokKind::ColumnRange { .. }
            | TokKind::RowRange { .. }
            | TokKind::TableRef { .. }
            | TokKind::ThreeDRef { .. }
            | TokKind::ExternalRef(_)
            | TokKind::Name { .. }
            | TokKind::Ident(_)
            | TokKind::ErrLit(ErrorValue::Ref)
    )
}

fn is_intersection(left: &TokKind, right: &TokKind) -> bool {
    (is_reference(left) || *left == TokKind::RParen)
        && (is_reference(right) || *right == TokKind::LParen)
        && !(*right == TokKind::LParen && matches!(left, TokKind::Ident(_) | TokKind::Name { .. }))
}

struct Lexer<'a> {
    input: &'a str,
    pos: usize,
    table_refs: Option<Vec<TableRefRewrite>>,
    is_range_name: &'a dyn Fn(&str) -> bool,
    is_sheet_span: Option<&'a SheetSpan<'a>>,
    evaluation_error: Option<&'a mut Option<ParseError>>,
    release_grammar: bool,
}

struct TableRefRewrite {
    start: usize,
    selector_start: usize,
    columns: Vec<(String, std::ops::Range<usize>)>,
}

impl Lexer<'_> {
    fn run(&mut self) -> Result<Vec<Token>, ParseError> {
        if self.input.len() > MAX_FORMULA_BYTES {
            return Err(ParseError::new(
                MAX_FORMULA_BYTES,
                "formula length exceeded cap",
            ));
        }
        let mut out = Vec::new();
        loop {
            let whitespace = self.pos;
            self.skip_ws();
            let start = self.pos;
            let Some(c) = self.peek() else { break };
            let kind = match c {
                '0'..='9' => self.lex_number_or_row_range()?,
                '.' => self.lex_number()?,
                '"' => self.lex_string()?,
                '#' => self.lex_error_literal()?,
                '\'' => self.lex_quoted_sheet_ref()?,
                '[' if self.release_grammar => self.lex_released_workbook_function(start)?,
                '[' => self.lex_bracket_ref(start)?,
                '(' => self.punct(TokKind::LParen),
                ')' => self.punct(TokKind::RParen),
                ',' => self.punct(TokKind::Comma),
                ':' => self.punct(TokKind::Colon),
                '{' => self.punct(TokKind::LBrace),
                '}' => self.punct(TokKind::RBrace),
                ';' => self.punct(TokKind::Semicolon),
                '+' => self.punct(TokKind::Plus),
                '-' => self.punct(TokKind::Minus),
                '*' => self.punct(TokKind::Star),
                '/' => self.punct(TokKind::Slash),
                '^' => self.punct(TokKind::Caret),
                '&' => self.punct(TokKind::Amp),
                '%' => self.punct(TokKind::Percent),
                '=' => self.punct(TokKind::Eq),
                '<' => {
                    self.bump();
                    match self.peek() {
                        Some('=') => {
                            self.bump();
                            TokKind::Le
                        }
                        Some('>') => {
                            self.bump();
                            TokKind::Ne
                        }
                        _ => TokKind::Lt,
                    }
                }
                '>' => {
                    self.bump();
                    match self.peek() {
                        Some('=') => {
                            self.bump();
                            TokKind::Ge
                        }
                        _ => TokKind::Gt,
                    }
                }
                c if c.is_alphabetic() || matches!(c, '$' | '_' | '\\') => {
                    self.lex_word_or_ref()?
                }
                other => {
                    return Err(ParseError::new(
                        start,
                        format!("unexpected character {other:?}"),
                    ));
                }
            };
            if !self.release_grammar
                && self.input[whitespace..start].contains(' ')
                && out
                    .last()
                    .is_some_and(|token: &Token| is_intersection(&token.kind, &kind))
            {
                out.push(Token {
                    kind: TokKind::Intersection,
                    start: whitespace,
                    end: start,
                });
            }
            out.push(Token {
                kind,
                start,
                end: self.pos,
            });
            if out.len() > MAX_TOKENS {
                return Err(ParseError::new(start, "formula token count exceeded cap"));
            }
        }
        Ok(out)
    }

    fn punct(&mut self, kind: TokKind) -> TokKind {
        self.bump();
        kind
    }

    fn peek(&self) -> Option<char> {
        self.input[self.pos..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn skip_ws(&mut self) {
        self.pos = self.input.len() - self.after_ws().len();
    }

    fn after_ws(&self) -> &str {
        self.input[self.pos..].trim_start_matches([' ', '\t', '\r', '\n'])
    }

    fn consume_bang(&mut self) -> bool {
        if self.release_grammar {
            return self.peek() == Some('!') && self.bump().is_some();
        }
        if !self.after_ws().starts_with('!') {
            return false;
        }
        let qualifier_end = self.pos;
        self.skip_ws();
        let bang = self.pos;
        self.bump();
        self.skip_ws();
        if bang != qualifier_end || self.pos != bang + 1 {
            self.reject_for_evaluation(bang, "whitespace around a sheet qualifier is unsupported");
        }
        true
    }

    fn reject_for_evaluation(&mut self, pos: usize, message: &'static str) {
        if let Some(error) = &mut self.evaluation_error {
            error.get_or_insert_with(|| ParseError::new(pos, message));
        }
    }

    /// read a maximal name/reference run.
    fn read_word(&mut self) -> String {
        let start = self.pos;
        while self.peek().is_some_and(is_word_char) {
            self.bump();
        }
        self.input[start..self.pos].to_string()
    }

    fn lex_number(&mut self) -> Result<TokKind, ParseError> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
        }
        if self.peek() == Some('.') {
            self.bump();
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.bump();
            }
        }
        if matches!(self.peek(), Some('e' | 'E')) {
            self.bump();
            if matches!(self.peek(), Some('+' | '-')) {
                self.bump();
            }
            let exp_start = self.pos;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.bump();
            }
            if self.pos == exp_start {
                return Err(ParseError::new(start, "malformed number exponent"));
            }
        }
        let text = &self.input[start..self.pos];
        let value = literal_value(text)
            .ok_or_else(|| ParseError::new(start, format!("malformed number {text:?}")))?;
        let value = literal_in_range(value)
            .ok_or_else(|| ParseError::new(start, "number is outside the range excel accepts"))?;
        Ok(TokKind::Num(value))
    }

    fn lex_number_or_row_range(&mut self) -> Result<TokKind, ParseError> {
        let start = self.pos;
        let rest = &self.input[start..];
        let after_digits = rest.trim_start_matches(|ch: char| ch.is_ascii_digit());
        if let Some(tail) = after_digits.trim_start().strip_prefix(':') {
            if self.release_grammar {
                let tail = tail.trim_start();
                if tail
                    .strip_prefix('$')
                    .unwrap_or(tail)
                    .starts_with(|ch: char| ch.is_ascii_digit())
                {
                    return self.lex_word_or_ref();
                }
                return self.lex_number();
            }
            self.pos = self.input.len() - after_digits.len();
            let first = &self.input[start..self.pos];
            if let Some(kind) = self.try_range_token(&None, first) {
                return Ok(kind);
            }
            self.pos = start;
        }
        self.lex_number()
    }

    fn lex_string(&mut self) -> Result<TokKind, ParseError> {
        let start = self.pos;
        self.bump();
        let mut s = String::new();
        loop {
            match self.bump() {
                None => return Err(ParseError::new(start, "unterminated string")),
                Some('"') => {
                    if self.peek() == Some('"') {
                        self.bump();
                        s.push('"');
                    } else {
                        break;
                    }
                }
                Some(c) => s.push(c),
            }
        }
        Ok(TokKind::Str(s))
    }

    fn lex_error_literal(&mut self) -> Result<TokKind, ParseError> {
        let start = self.pos;
        let rest = &self.input[start..];
        for (lit, val) in ERROR_LITERALS {
            if rest.starts_with(lit) {
                self.pos += lit.len();
                return Ok(TokKind::ErrLit(*val));
            }
        }
        Err(ParseError::new(start, "unknown error literal"))
    }

    fn lex_released_workbook_function(&mut self, start: usize) -> Result<TokKind, ParseError> {
        if let Some((index, name)) = self.input[start + 1..].split_once("]!") {
            let word = name
                .find(|ch: char| !ch.is_alphanumeric() && !matches!(ch, '_' | '.'))
                .unwrap_or(name.len());
            if !index.is_empty()
                && index.bytes().all(|byte| byte.is_ascii_digit())
                && word > 0
                && name[word..].starts_with('(')
            {
                self.pos = start + 1 + index.len() + 2 + word;
                return Ok(TokKind::Ident(self.input[start..self.pos].to_owned()));
            }
        }
        Err(ParseError::new(start, "unexpected character '['"))
    }

    fn lex_bracket_ref(&mut self, start: usize) -> Result<TokKind, ParseError> {
        if let Some(kind) = self.try_external_ref(start)? {
            return Ok(kind);
        }
        let kind = self.lex_table_ref(None, String::new(), start)?;
        if matches!(&self.input[start..self.pos], "[,]" | "[:]")
            || matches!(&kind, TokKind::TableRef { spec, .. } if *spec == TableSpec::default())
        {
            return Err(ParseError::new(start, "empty local structured reference"));
        }
        if self
            .peek()
            .is_some_and(|ch| matches!(ch, '[' | '\'') || is_word_char(ch))
        {
            return Err(ParseError::new(
                self.pos,
                "expected an operator after the selector",
            ));
        }
        Ok(kind)
    }

    fn try_external_ref(&mut self, start: usize) -> Result<Option<TokKind>, ParseError> {
        let input = self.input;
        let bracket = self.pos;
        let Some(book) = input[bracket..].strip_prefix('[') else {
            return Ok(None);
        };
        let Some(end) = book.find(['[', ']', '"', '\'']) else {
            return Ok(None);
        };
        if end == 0
            || !book[end..].starts_with(']')
            || TableBand::parse(&book[..end]).is_some()
            || book[..end].contains(|ch: char| {
                ch.is_whitespace()
                    || matches!(ch, '@' | ':' | '+' | '*' | '/' | '\\' | '<' | '>' | '=')
            })
        {
            return Ok(None);
        }
        let prefix_end = bracket + end + 2;
        self.pos = prefix_end;
        let reference = if self.peek() == Some('!') && self.consume_bang() {
            if self.input[self.pos..].starts_with("#REF!") {
                let error = self.lex_error_literal()?;
                return Ok(Some(TokKind::ExternalRef(Box::new(error))));
            }
            let name_start = self.pos;
            let name = self.read_word();
            if name.is_empty() {
                return Err(ParseError::new(
                    self.pos,
                    "expected an external defined name",
                ));
            }
            let index = &book[..end];
            if bracket == start
                && index.bytes().all(|byte| byte.is_ascii_digit())
                && &input[prefix_end..name_start] == "!"
                && !name.contains(['$', '\\'])
                && self.peek() == Some('(')
            {
                let prefix = &input[start..prefix_end];
                return Ok(Some(TokKind::Ident(format!("{prefix}!{name}"))));
            }
            if self.peek() == Some('[') {
                self.lex_table_ref(None, name, start)?
            } else {
                TokKind::Name { scope: None, name }
            }
        } else {
            let sheet = self.read_word();
            if sheet.is_empty() {
                self.pos = bracket;
                return Ok(None);
            }
            let Some(kind) = self.try_sheet_reference(&sheet, false, start)? else {
                self.pos = bracket;
                return Ok(None);
            };
            kind
        };
        Ok(Some(TokKind::ExternalRef(Box::new(reference))))
    }

    fn read_sheet_endpoint(&mut self) -> Option<String> {
        if self.peek() == Some('\'') {
            let token = parse_sheet_token(self.input, self.pos)?;
            self.pos = token.end;
            Some(token.name)
        } else {
            let word = self.read_word();
            (!word.is_empty()).then_some(word)
        }
    }

    fn lex_quoted_sheet_ref(&mut self) -> Result<TokKind, ParseError> {
        let start = self.pos;
        let sheet = self
            .read_sheet_endpoint()
            .ok_or_else(|| ParseError::new(start, "unterminated sheet name"))?;
        let kind = self
            .try_sheet_reference(&sheet, true, start)?
            .ok_or_else(|| ParseError::new(self.pos, "expected a sheet qualifier"))?;
        if self.release_grammar {
            return Ok(kind);
        }
        if is_path_qualifier(&sheet) {
            self.reject_for_evaluation(start, "workbook path qualifiers are unsupported");
        }
        if (workbook_scope(&sheet).is_some() || is_path_qualifier(&sheet))
            && !(matches!(kind, TokKind::Name { .. }) && self.after_ws().starts_with('('))
        {
            return Ok(TokKind::ExternalRef(Box::new(kind)));
        }
        Ok(kind)
    }

    fn try_sheet_reference(
        &mut self,
        first: &str,
        quoted: bool,
        start: usize,
    ) -> Result<Option<TokKind>, ParseError> {
        if self.consume_bang() {
            if self.release_grammar {
                return self.lex_reference(first.to_owned(), start).map(Some);
            }
            if quoted
                && let Some((first, last)) = workbook_scope(first)
                    .or_else(|| (!is_path_qualifier(first)).then_some(first))
                    .and_then(|scope| scope.split_once(':'))
            {
                if first.is_empty() || last.is_empty() || last.contains(':') {
                    return Err(ParseError::new(start, "invalid 3-D sheet qualifier"));
                }
                return self.read_3d_target(first, last).map(Some).ok_or_else(|| {
                    ParseError::new(start, "expected an address after a 3-D qualifier")
                });
            }
            if !quoted && !has_unquoted_sheet_chars(first) {
                return Err(ParseError::new(start, "sheet name must be quoted"));
            }
            return self.lex_reference(first.to_owned(), start).map(Some);
        }
        if self.release_grammar
            || self.peek() != Some(':')
            || !(quoted || is_unquoted_sheet(first))
            || (!quoted && start + first.len() == self.pos && (self.is_range_name)(first))
        {
            return Ok(None);
        }
        let save = self.pos;
        self.bump();
        let quoted_last = self.peek() == Some('\'');
        if let Some(last) = self.read_sheet_endpoint()
            && self.consume_bang()
        {
            let first = workbook_scope(first).unwrap_or(first);
            if (quoted || quoted_last)
                && (first.is_empty()
                    || last.is_empty()
                    || first.contains(':')
                    || last.contains(':'))
            {
                return Err(ParseError::new(start, "invalid 3-D sheet qualifier"));
            }
            if (quoted_last || has_unquoted_sheet_chars(&last))
                && let Some(kind) = self.read_3d_target(first, &last)
                && (quoted
                    || &self.input[start..save] != first
                    || last.contains([':', '['])
                    || is_path_qualifier(&last)
                    || self
                        .is_sheet_span
                        .is_none_or(|is_span| is_span(first, &last)))
            {
                return Ok(Some(kind));
            }
        }
        self.pos = save;
        Ok(None)
    }

    fn read_3d_target(&mut self, first: &str, last: &str) -> Option<TokKind> {
        let target = if self.input[self.pos..].starts_with("#REF!") {
            self.lex_error_literal().ok()?
        } else {
            let word = self.read_word();
            self.try_address(&None, &word)?
        };
        Some(TokKind::ThreeDRef {
            first: first.to_owned(),
            last: last.to_owned(),
            target: Box::new(target),
        })
    }

    fn lex_word_or_ref(&mut self) -> Result<TokKind, ParseError> {
        let start = self.pos;
        let word = self.read_word();
        let end = self.pos;
        if !self.release_grammar
            && word.len() == 1
            && word.as_bytes()[0].is_ascii_alphabetic()
            && let Some(path) = self.input[end..].strip_prefix(":\\")
        {
            let after_path = path.trim_start_matches(is_word_char);
            self.pos = self.input.len() - after_path.len();
        }
        let path_end = self.pos;
        if !self.release_grammar
            && (path_end != end || word.ends_with('\\'))
            && let Some(kind) = self.try_external_ref(start)?
        {
            if !self.input[start..path_end].ends_with('\\') {
                return Err(ParseError::new(
                    path_end,
                    "expected a path separator before the workbook",
                ));
            }
            return Ok(kind);
        }
        self.pos = end;
        if let Some(kind) = self.try_sheet_reference(&word, false, start)? {
            return Ok(kind);
        }
        if self.peek() == Some('[') {
            return self.lex_table_ref(None, word, start);
        }
        if self.peek() == Some('(') {
            return Ok(TokKind::Ident(word));
        }
        if word.eq_ignore_ascii_case("TRUE") {
            return Ok(TokKind::Bool(true));
        }
        if word.eq_ignore_ascii_case("FALSE") {
            return Ok(TokKind::Bool(false));
        }
        Ok(self
            .try_address(&None, &word)
            .unwrap_or(TokKind::Ident(word)))
    }

    /// `Table[...]`: either one bare item (`Table[Col]`, `Table[#Headers]`,
    /// `Table[@Col]`) or a bracketed list (`Table[[#This Row],[Col]]`).
    fn lex_table_ref(
        &mut self,
        sheet: Option<String>,
        table: String,
        start: usize,
    ) -> Result<TokKind, ParseError> {
        let selector_start = self.pos;
        let mut columns = self.table_refs.as_ref().map(|_| Vec::new());
        let spec = self.read_table_spec(start, |column, span| {
            if let Some(columns) = &mut columns {
                columns.push((column.to_owned(), span));
            }
        })?;
        if let (Some(table_refs), Some(columns)) = (&mut self.table_refs, columns) {
            table_refs.push(TableRefRewrite {
                start,
                selector_start,
                columns,
            });
        }
        Ok(TokKind::TableRef { sheet, table, spec })
    }

    fn read_table_spec(
        &mut self,
        start: usize,
        mut column: impl FnMut(&str, std::ops::Range<usize>),
    ) -> Result<TableSpec, ParseError> {
        self.bump();
        let mut spec = TableSpec::default();
        if self.peek() == Some(']') {
            self.bump();
            return Ok(spec);
        }
        let rest = &self.input[self.pos..];
        let nested = rest.trim_start_matches([' ', '\t', '\n', '\r']);
        if !self.release_grammar && nested.starts_with("@[") {
            self.skip_ws();
            self.bump();
            spec.bands.push(TableBand::ThisRow);
        } else if !nested.starts_with('[') {
            self.read_table_spec_item(&mut spec, start, &mut column)?;
            return Ok(spec);
        }
        let mut items = 0;
        loop {
            self.skip_ws();
            match self.peek() {
                Some('[') => {
                    self.bump();
                    items += 1;
                    if items > MAX_TABLE_SPEC_ITEMS {
                        return Err(ParseError::new(
                            start,
                            "table reference item count exceeded cap",
                        ));
                    }
                    self.read_table_spec_item(&mut spec, start, &mut column)?;
                }
                Some(',' | ':') => {
                    self.bump();
                }
                Some(']') => {
                    self.bump();
                    break;
                }
                _ => return Err(ParseError::new(start, "malformed table reference")),
            }
        }
        Ok(spec)
    }

    fn read_table_spec_item(
        &mut self,
        spec: &mut TableSpec,
        start: usize,
        column: &mut impl FnMut(&str, std::ops::Range<usize>),
    ) -> Result<(), ParseError> {
        if !self.release_grammar && self.peek() == Some('@') {
            self.bump();
            spec.bands.push(TableBand::ThisRow);
        }
        let item_start = self.pos;
        let is_band = self.peek() == Some('#');
        let mut item = String::new();
        loop {
            match self.bump() {
                None => return Err(ParseError::new(start, "unterminated table reference")),
                Some(']') => break,
                Some('\'') => match self.bump() {
                    None => return Err(ParseError::new(start, "unterminated table reference")),
                    Some(escaped) => item.push(escaped),
                },
                Some(c) => item.push(c),
            }
        }
        if self.release_grammar && item.starts_with('@') {
            spec.bands.push(TableBand::ThisRow);
            item.remove(0);
        }
        if item.is_empty() {
            return Ok(());
        }
        let is_band = if self.release_grammar {
            item.starts_with('#')
        } else {
            is_band
        };
        if is_band {
            let band = TableBand::parse(&item)
                .ok_or_else(|| ParseError::new(start, "unknown table band selector"))?;
            spec.bands.push(band);
        } else {
            column(&item, item_start..self.pos - 1);
            if spec.first_column.is_none() {
                spec.first_column = Some(item);
            } else if spec.last_column.is_none() {
                spec.last_column = Some(item);
            } else {
                return Err(ParseError::new(start, "too many table columns"));
            }
        }
        Ok(())
    }

    fn lex_reference(&mut self, sheet: String, start: usize) -> Result<TokKind, ParseError> {
        if self.input[self.pos..].starts_with("#REF!") {
            return self.lex_error_literal();
        }
        let word = self.read_word();
        if word.is_empty() {
            return Err(ParseError::new(start, "expected reference or defined name"));
        }
        let sheet = Some(sheet);
        if !self.release_grammar && self.peek() == Some('[') {
            return self.lex_table_ref(sheet, word, start);
        }
        if self.evaluation_error.is_some()
            && self.peek() == Some('(')
            && CellRef::parse_a1(&word.to_ascii_uppercase()).is_ok()
        {
            self.reject_for_evaluation(start, "qualified cell-shaped calls are unsupported");
        }
        Ok(self.try_address(&sheet, &word).unwrap_or(TokKind::Name {
            scope: sheet,
            name: word,
        }))
    }

    fn try_address(&mut self, sheet: &Option<String>, word: &str) -> Option<TokKind> {
        if let Some(range) = self.try_range_token(sheet, word) {
            return Some(range);
        }
        if !self.release_grammar && !self.ends_address() {
            return None;
        }
        let cell = CellRef::parse_a1(&word.to_ascii_uppercase()).ok()?;
        Some(TokKind::Ref {
            sheet: sheet.clone(),
            cell,
        })
    }

    fn ends_address(&self) -> bool {
        !matches!(self.peek(), Some('[' | '(')) && !self.after_ws().starts_with('!')
    }

    fn try_range_token(&mut self, sheet: &Option<String>, word: &str) -> Option<TokKind> {
        if self.release_grammar {
            return self.try_released_range_token(sheet, word);
        }
        if !self.after_ws().starts_with(':') {
            return None;
        }
        let save = self.pos;
        self.skip_ws();
        self.bump();
        self.skip_ws();
        let adjacent_colon = self.pos == save + 1;
        let end = self.read_word();
        let ends_address = self.ends_address();
        if ends_address || self.evaluation_error.is_some() {
            let source = format!("{word}:{end}");
            let kind = CellRange::parse_a1(&source.to_ascii_uppercase())
                .map(|range| TokKind::Range {
                    sheet: sheet.clone(),
                    range,
                })
                .or_else(|_| {
                    ColumnRange::parse_a1(&source).map(|range| TokKind::ColumnRange {
                        sheet: sheet.clone(),
                        range,
                    })
                })
                .or_else(|_| {
                    RowRange::parse_a1(&source).map(|range| TokKind::RowRange {
                        sheet: sheet.clone(),
                        range,
                    })
                });
            if let Ok(kind) = kind {
                let released_range = adjacent_colon || !matches!(kind, TokKind::Range { .. });
                if ends_address && (released_range || self.evaluation_error.is_none()) {
                    return Some(kind);
                }
                if !ends_address && released_range {
                    self.reject_for_evaluation(save, "range endpoint is unsupported");
                }
            }
        }
        self.pos = save;
        None
    }

    fn try_released_range_token(&mut self, sheet: &Option<String>, word: &str) -> Option<TokKind> {
        if !self.input[self.pos..].trim_start().starts_with(':') {
            return None;
        }
        let save = self.pos;
        if column(word).is_ok() || row(word).is_ok() {
            self.skip_ws();
            self.bump();
            self.skip_ws();
            let end = self.read_word();
            let source = format!("{word}:{end}");
            if let Ok(range) = ColumnRange::parse_a1(&source) {
                return Some(TokKind::ColumnRange {
                    sheet: sheet.clone(),
                    range,
                });
            }
            if let Ok(range) = RowRange::parse_a1(&source) {
                return Some(TokKind::RowRange {
                    sheet: sheet.clone(),
                    range,
                });
            }
            self.pos = save;
        }
        if self.peek() == Some(':') {
            self.bump();
            let end = self.read_word();
            if let Ok(range) = CellRange::parse_a1(&format!("{word}:{end}").to_ascii_uppercase()) {
                return Some(TokKind::Range {
                    sheet: sheet.clone(),
                    range,
                });
            }
            self.pos = save;
        }
        None
    }
}

