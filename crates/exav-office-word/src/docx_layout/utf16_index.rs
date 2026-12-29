// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! UTF-16 offsets into UTF-8 text without rescanning it from the start.
//!
//! Line resolution slices one run once per line it spans. A typed paragraph
//! is often a single long run, so walking the run from its start for every
//! line made a paragraph's layout grow with the square of its length.

use std::cell::OnceCell;

const STRIDE: usize = 32;

pub(crate) struct Utf16Index<'a> {
    text: &'a str,
    units: usize,
    marks: Vec<(usize, usize)>,
}

impl<'a> Utf16Index<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        if text.is_ascii() {
            return Self {
                text,
                units: text.len(),
                marks: Vec::new(),
            };
        }
        let mut marks = Vec::with_capacity(text.len() / STRIDE + 1);
        let mut units = 0usize;
        for (count, (byte, ch)) in text.char_indices().enumerate() {
            if count % STRIDE == 0 {
                marks.push((units, byte));
            }
            units += ch.len_utf16();
        }
        Self { text, units, marks }
    }

    pub(crate) fn len(&self) -> usize {
        self.units
    }

    /// The last scalar boundary at or before `unit`, as (unit, byte).
    fn floor(&self, unit: usize) -> (usize, usize) {
        let unit = unit.min(self.units);
        if self.marks.is_empty() {
            return (unit, unit);
        }
        let mark = self.marks.partition_point(|&(at, _)| at <= unit) - 1;
        let (mut at, mut byte) = self.marks[mark];
        for ch in self.text[byte..].chars() {
            let next = at + ch.len_utf16();
            if next > unit {
                break;
            }
            at = next;
            byte += ch.len_utf8();
        }
        (at, byte)
    }

    /// The first scalar boundary at or after `unit`, as a byte offset.
    fn ceil_byte(&self, unit: usize) -> usize {
        let (at, byte) = self.floor(unit);
        if at >= unit.min(self.units) {
            byte
        } else {
            byte + self.text[byte..].chars().next().map_or(0, char::len_utf8)
        }
    }

    /// The byte offset of `unit` when it falls on a scalar boundary.
    pub(crate) fn exact_byte(&self, unit: usize) -> Option<usize> {
        let (at, byte) = self.floor(unit);
        (at == unit).then_some(byte)
    }

    /// The scalars lying wholly inside `[start, end)` in UTF-16 units: a
    /// bound inside a surrogate pair drops that pair rather than splitting it.
    pub(crate) fn whole_scalars(&self, start: usize, end: usize) -> &'a str {
        let start = start.min(self.units);
        let end = end.max(start).min(self.units);
        let low = self.ceil_byte(start);
        let high = self.floor(end).1;
        if low >= high {
            ""
        } else {
            &self.text[low..high]
        }
    }
}

/// One lazily built [`Utf16Index`] per run of a paragraph, shared by all of
/// its lines.
pub(crate) struct RunTexts<'a> {
    cells: Vec<OnceCell<Utf16Index<'a>>>,
}

impl<'a> RunTexts<'a> {
    pub(crate) fn new(runs: usize) -> Self {
        Self {
            cells: (0..runs).map(|_| OnceCell::new()).collect(),
        }
    }

    pub(crate) fn get(&self, run_index: usize, text: &'a str) -> &Utf16Index<'a> {
        self.cells[run_index].get_or_init(|| Utf16Index::new(text))
    }
}

