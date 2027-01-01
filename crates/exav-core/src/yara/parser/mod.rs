//! YARA source to AST: yara-x-parser, vendored (see README.md).
//!
//! The parser emits a stream of events ([`cst::Event`]), from which
//! `ast::cst2ast` builds the AST. No syntax tree is built.
//!
//! Derived from yara-x-parser 1.25.0 `src/lib.rs` (BSD-3-Clause), see
//! LICENSE-YARA-X. Copyright (c) 2024. The YARA-X Authors.

use std::fmt::{Display, Formatter};
use std::ops::Range;

pub(crate) use parser::Parser;

pub(crate) mod ast;
pub(crate) mod cst;
#[allow(clippy::module_inception)]
mod parser;
mod tokenizer;

/// Starting and ending positions of some token inside the source code.
#[derive(Default, Clone, Debug, Hash, Eq, PartialEq)]
pub(crate) struct Span(pub Range<u32>);

impl From<logos::Span> for Span {
    fn from(value: logos::Span) -> Self {
        Self(value.start as u32..value.end as u32)
    }
}

impl Display for Span {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}..{}]", self.start(), self.end())
    }
}

impl Span {
    const MAX: usize = u32::MAX as usize;

    /// Offset within the source code (in bytes) were the span starts.
    #[inline]
    pub fn start(&self) -> usize {
        self.0.start as usize
    }

    /// Offset within the source code (in bytes) where the span ends.
    #[inline]
    pub fn end(&self) -> usize {
        self.0.end as usize
    }

    /// Returns the span as a range of byte offsets.
    #[inline]
    pub fn range(&self) -> Range<usize> {
        self.0.start as usize..self.0.end as usize
    }

    /// Returns the length of the span.
    #[inline]
    pub fn len(&self) -> usize {
        self.range().len()
    }

    /// Returns true of the span is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.range().is_empty()
    }

    /// Returns a new [`Span`] that combines this span with `other`.
    ///
    /// The resulting span goes from `self.start()` to `other.end()`.
    pub fn combine(&self, other: &Self) -> Self {
        Self(self.0.start..other.0.end)
    }

    /// Returns true if this span completely contains `other`.
    ///
    /// Both the start and end of the `other` span must be within the limits of
    /// this span.
    pub fn contains(&self, other: &Self) -> bool {
        self.0.contains(&other.0.start) && self.0.contains(&other.0.end.saturating_sub(1))
    }

    /// Returns a new [`Span`] that is a subspan of the original one.
    ///
    /// `start` and `end` are the starting and ending offset of the subspan,
    /// relative to the start of the original span.
    pub fn subspan(&self, start: usize, end: usize) -> Span {
        assert!(start <= self.end() - self.start());
        assert!(end <= self.end() - self.start());
        Self(self.0.start + start as u32..self.0.start + end as u32)
    }

    /// Displace the span by adding `offset` to both the starting and
    /// ending positions.
    ///
    /// # Panics
    ///
    /// Panics if the new span has a start or end positions that are
    /// negative or larger than `Span::MAX`.
    pub fn offset(mut self, offset: isize) -> Self {
        if offset.is_negative() {
            let offset = offset.unsigned_abs() as u32;
            self.0.start = self.0.start.checked_sub(offset).unwrap();
            self.0.end = self.0.end.checked_sub(offset).unwrap();
        } else {
            let offset = offset as u32;
            self.0.start = self.0.start.checked_add(offset).unwrap();
            self.0.end = self.0.end.checked_add(offset).unwrap();
        }
        self
    }
}
