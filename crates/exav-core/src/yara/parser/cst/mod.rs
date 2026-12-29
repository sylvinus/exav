//! The events the parser emits, which `ast::cst2ast` reads.
//!
//! Derived from yara-x-parser 1.25.0 `src/cst/mod.rs` (BSD-3-Clause), see
//! LICENSE-YARA-X. Copyright (c) 2024. The YARA-X Authors.

use crate::yara::parser::Span;

pub(crate) use syntax_kind::SyntaxKind;

pub(crate) mod syntax_kind;
pub(crate) mod syntax_stream;

/// Each of the events produced by the parser.
///
/// `Begin` and `End` come in pairs around a non-terminal symbol, `Token` is a
/// terminal symbol (whitespace and comments included), and `Error` is an error
/// message of the parser (not the same as `Begin { kind: ERROR }`, which opens
/// the portion of the source that could not be parsed).
#[derive(Debug, PartialEq)]
pub(crate) enum Event {
    /// Indicates the beginning of a non-terminal production in the grammar.
    Begin { kind: SyntaxKind, span: Span },
    /// Indicates the end of a non-terminal production in the grammar.
    End { kind: SyntaxKind, span: Span },
    /// A terminal symbol in the grammar.
    Token { kind: SyntaxKind, span: Span },
    /// An error found during the parsing of the source.
    Error { message: String, span: Span },
}
