//! The bounds on a conversion and what it has used of them, for the three
//! converters. What an element costs in the model of each is counted next to
//! the model (`docs::model`, `sheets::model`, `slides::model`), as methods of
//! [`Budget`].

use super::error::{Error, Result};

/// Bounds on the work one conversion may do. A document past one of them is
/// refused with [`Error::TooLarge`] rather than partly converted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Limits {
    /// Bytes of input.
    pub max_input: u64,
    /// Memory the model and the output may take, as the model of the
    /// converter counts it: an estimate per paragraph, cell and shape, the
    /// bytes of text, each picture and decompressed part, and the package
    /// written so far.
    pub max_memory: u64,
    /// Bytes of one decompressed part of a package or stream.
    pub max_part: u64,
    /// Paragraphs of a text document, over the body, notes, headers and
    /// footers.
    pub max_paragraphs: u64,
    /// Cells of a text document's tables, or written to a workbook (empty
    /// styled ones included), over all sheets.
    pub max_cells: u64,
    /// Sheets of a workbook (Numbers: tables).
    pub max_sheets: u32,
    /// Slides.
    pub max_slides: u32,
    /// Shapes over all slides, masters and layouts of a presentation, group
    /// members included.
    pub max_shapes: u64,
    /// Links kept by a text extraction, whose label differs from their
    /// target. A further one is left out and the text says it was cut.
    pub max_links: u64,
    /// Entries of one list the other bounds do not count: the cells of a table
    /// row, the comments, merges or drawings of a sheet, the drawings of a
    /// slide. Further ones are left out, and the conversion and the text say
    /// so. `u64::MAX` is no limit.
    pub max_items: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_input: 512 << 20,
            max_memory: 1 << 30,
            max_part: 256 << 20,
            max_paragraphs: 5_000_000,
            max_cells: 4_000_000,
            max_sheets: 4096,
            max_slides: 10_000,
            max_shapes: 1_000_000,
            max_links: exav_unpack::DEFAULT_MAX_PAGE_LINKS,
            max_items: 1 << 20,
        }
    }
}

impl Limits {
    /// Defaults with another memory bound.
    pub fn with_max_memory(mut self, bytes: u64) -> Self {
        self.max_memory = bytes;
        self
    }

    /// Defaults with another paragraph bound.
    pub fn with_max_paragraphs(mut self, n: u64) -> Self {
        self.max_paragraphs = n;
        self
    }

    /// Defaults with another cell bound.
    pub fn with_max_cells(mut self, n: u64) -> Self {
        self.max_cells = n;
        self
    }

    /// Defaults with another shape bound.
    pub fn with_max_shapes(mut self, n: u64) -> Self {
        self.max_shapes = n;
        self
    }

    /// Defaults with another bound on the entries of one list.
    pub fn with_max_items(mut self, n: u64) -> Self {
        self.max_items = n;
        self
    }
}

/// The sentence for what [`Budget::left_out`] names.
pub(crate) fn not_read(what: &str) -> String {
    format!("the document is not read whole: {what} are left out")
}

/// Columns the formatting of empty cells may be checked over, and cells the
/// lines of Numbers and Keynote tables may be drawn along, in all.
const MAX_SWEPT: u64 = 1 << 26;

/// Merges a new merge may be compared with for an overlap, in all.
const MAX_COMPARED: u64 = 1 << 27;

/// What a conversion has used of its [`Limits`].
pub(crate) struct Budget {
    pub limits: Limits,
    pub(crate) paragraphs: u64,
    pub(crate) cells: u64,
    pub(crate) shapes: u64,
    memory: u64,
    swept: u64,
    max_swept: u64,
    compared: u64,
    max_compared: u64,
    /// The first thing left out for a limit, see [`Budget::cut`].
    left_out: Option<String>,
    /// The slides to convert, by index; the others are counted only.
    wanted: std::ops::Range<usize>,
    /// Tried on an encrypted workbook, before the default password.
    pub(crate) passwords: Vec<String>,
}

impl Budget {
    pub fn new(limits: Limits) -> Self {
        Budget {
            limits,
            paragraphs: 0,
            cells: 0,
            shapes: 0,
            memory: 0,
            swept: 0,
            max_swept: MAX_SWEPT,
            compared: 0,
            max_compared: MAX_COMPARED,
            left_out: None,
            wanted: 0..usize::MAX,
            passwords: Vec::new(),
        }
    }

    /// Opens an encrypted workbook with one of `passwords`.
    pub fn with_passwords(mut self, passwords: &[String]) -> Self {
        self.passwords = passwords.to_vec();
        self
    }

    /// Converts only the slides of `range`.
    pub fn only(mut self, range: std::ops::Range<usize>) -> Self {
        self.wanted = range;
        self
    }

    /// Whether slide `index` is converted.
    pub fn wants(&self, index: usize) -> bool {
        self.wanted.contains(&index)
    }

    #[cfg(test)]
    pub fn with_max_swept(mut self, columns: u64) -> Self {
        self.max_swept = columns;
        self
    }

    #[cfg(test)]
    pub fn with_max_compared(mut self, merges: u64) -> Self {
        self.max_compared = merges;
        self
    }

    /// Whether a merge may be compared with `merges` more, counting them if so.
    pub fn compare(&mut self, merges: u64) -> bool {
        let total = self.compared.saturating_add(merges);
        if total > self.max_compared {
            return false;
        }
        self.compared = total;
        true
    }

    /// Whether `columns` more may be passed over, counting them if so.
    pub fn sweep(&mut self, columns: u64) -> bool {
        let total = self.swept.saturating_add(columns);
        if total > self.max_swept {
            return false;
        }
        self.swept = total;
        true
    }

    /// Content was left out and the conversion goes on. The first reason is
    /// kept: it becomes a warning of the conversion and makes the text cut.
    pub fn cut(&mut self, reason: impl Into<String>) {
        if self.left_out.is_none() {
            self.left_out = Some(reason.into());
        }
    }

    /// Content nested deeper than `depth`, which a reader follows, was left
    /// out.
    pub fn cut_deep(&mut self, what: &str, depth: usize) {
        if self.left_out.is_none() {
            self.left_out = Some(format!("{what} nested deeper than {depth}"));
        }
    }

    /// Why content was left out, if any was.
    pub fn left_out(&self) -> Option<&str> {
        self.left_out.as_deref()
    }

    /// Whether a list of `have` entries may take one more. `what` names its
    /// entries, for the reason kept when it may not.
    pub fn item(&mut self, have: usize, what: &str) -> bool {
        let max = self.limits.max_items;
        if (have as u64) < max {
            return true;
        }
        if self.left_out.is_none() {
            self.left_out = Some(format!("{what} past the first {max}"));
        }
        false
    }

    /// Appends `entry` to `list` and counts its memory, or leaves it out past
    /// the limit of [`Budget::item`].
    pub fn push<T>(&mut self, list: &mut Vec<T>, entry: T, what: &str) -> Result<()> {
        if self.item(list.len(), what) {
            self.alloc(size_of::<T>() as u64)?;
            list.push(entry);
        }
        Ok(())
    }

    /// The entries of `all` within the limit of [`Budget::item`].
    pub fn first<T>(&mut self, mut all: impl Iterator<Item = T>, what: &str) -> Vec<T> {
        let max = usize::try_from(self.limits.max_items).unwrap_or(usize::MAX);
        let out: Vec<T> = all.by_ref().take(max).collect();
        if all.next().is_some() {
            self.item(out.len(), what);
        }
        out
    }

    /// `bytes` more held in memory.
    pub fn alloc(&mut self, bytes: u64) -> Result<()> {
        self.memory = self.memory.saturating_add(bytes);
        if self.memory > self.limits.max_memory {
            return Err(Error::TooLarge("memory"));
        }
        Ok(())
    }

    /// What `xml::parse` charges the memory of a tree to.
    pub fn tree(&mut self) -> impl FnMut(u64) -> bool + '_ {
        |bytes| self.alloc(bytes).is_ok()
    }

    /// Memory counted so far.
    pub fn used(&self) -> u64 {
        self.memory
    }

    /// One more slide, `count` being those read so far.
    pub fn slide(&self, count: usize) -> Result<()> {
        if count as u64 >= u64::from(self.limits.max_slides) {
            return Err(Error::TooLarge("slides"));
        }
        Ok(())
    }

    /// Whether `n` more cells would still fit, without counting them.
    pub fn room_for_cells(&self, n: u64) -> bool {
        self.cells.saturating_add(n) <= self.limits.max_cells
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_is_bounded() {
        let mut b = Budget::new(Limits::default().with_max_memory(1000));
        assert!(b.alloc(999).is_ok());
        assert_eq!(b.alloc(2), Err(Error::TooLarge("memory")));
        assert_eq!(b.used(), 1001);
    }

    #[test]
    fn slides_are_bounded_and_a_range_picks_those_converted() {
        let limits = Limits {
            max_slides: 2,
            ..Limits::default()
        };
        let b = Budget::new(limits).only(1..3);
        assert!(b.slide(1).is_ok());
        assert_eq!(b.slide(2), Err(Error::TooLarge("slides")));
        assert!(!b.wants(0) && b.wants(1) && b.wants(2) && !b.wants(3));
    }

    #[test]
    fn a_list_past_its_bound_is_cut_and_the_first_reason_is_kept() {
        let mut b = Budget::new(Limits::default().with_max_items(2));
        let mut v = vec![];
        for i in 0..2u32 {
            b.push(&mut v, i, "notes").unwrap();
        }
        assert_eq!(b.first(0..2, "links"), [0, 1]);
        assert_eq!((b.left_out(), b.used()), (None, 8));
        b.push(&mut v, 2, "notes").unwrap();
        assert_eq!(b.first(0..3, "links"), [0, 1]);
        b.cut_deep("tables", 4);
        assert_eq!(v, [0, 1]);
        assert_eq!(b.left_out(), Some("notes past the first 2"));
        assert_eq!(b.used(), 8);

        let mut b = Budget::new(Limits::default().with_max_items(2));
        assert_eq!(b.first(0..3, "links"), [0, 1]);
        assert_eq!(b.left_out(), Some("links past the first 2"));

        let mut b = Budget::new(Limits::default().with_max_items(u64::MAX));
        assert!(b.item(usize::MAX, "notes") || usize::BITS == 64);
        assert_eq!(b.first(0..3, "links"), [0, 1, 2]);
        assert_eq!(b.left_out().is_some(), usize::BITS == 64);
    }

    #[test]
    fn what_a_pass_may_check_and_compare_is_counted_in_all() {
        let mut b = Budget::new(Limits::default())
            .with_max_swept(5)
            .with_max_compared(3);
        assert!(b.sweep(3) && b.sweep(2) && !b.sweep(1));
        assert!(b.compare(3) && !b.compare(1));
    }
}
