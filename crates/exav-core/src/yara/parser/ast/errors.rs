// Derived from yara-x-parser 1.25.0 `src/ast/errors.rs` (BSD-3-Clause), see
// LICENSE-YARA-X. Copyright (c) 2024. The YARA-X Authors.

use crate::yara::parser::Span;

#[derive(Debug, PartialEq, Eq)]
/// Error occurred while parsing the YARA source code.
pub enum Error {
    SyntaxError { message: String, span: Span },
    InvalidInteger { message: String, span: Span },
    InvalidFloat { message: String, span: Span },
    InvalidRegexpModifier { message: String, span: Span },
    InvalidEscapeSequence { message: String, span: Span },
    InvalidUTF8(Span),
    UnexpectedEscapeSequence(Span),
}
