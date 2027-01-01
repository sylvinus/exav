//! One budget of work and memory for a file, and shares of it for its pages.
//!
//! The state is of the thread, so that code far below an entry point can charge
//! it without being handed anything. An entry point opens it with [`file`]; a
//! thread that has none open reads XML under the default limits and has no
//! budget.
//!
//! When a budget is spent, every later charge is refused until its scope ends.
//! The code that is refused stops there and keeps what it has: nothing panics.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fmt;

/// What a file may cost. `None` is no limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Elements inside each other in one part. Always on: the parsers behind the
    /// reader recurse.
    pub xml_depth: u32,
    /// Bytes of the name of an element or attribute, or of a namespace.
    pub xml_name: Option<u64>,
    /// Bytes of the value of an attribute.
    pub xml_value: Option<u64>,
    /// Bytes of text between two tags.
    pub xml_text: Option<u64>,
    /// Attributes of an element.
    pub xml_attributes: Option<u64>,
    /// Namespace declarations in scope.
    pub xml_namespaces: Option<u64>,
    /// Elements of one part.
    pub part_elements: Option<u64>,
    /// Elements read for the file, a part read twice counting twice.
    pub file_elements: Option<u64>,
    /// Units of work for the file.
    pub file_work: Option<u64>,
    /// Bytes held for the file.
    pub file_memory: Option<u64>,
    /// Units of work for one page, slide or sheet.
    pub page_work: Option<u64>,
    /// Bytes held for one page, slide or sheet.
    pub page_memory: Option<u64>,
    /// Squares of 4 by 4 pixels the lines of one path may cross at once, 8 bytes
    /// each. A path over it is drawn in lower bands, or left out.
    pub path_squares: Option<u64>,
    /// Dashes of one path.
    pub path_dashes: Option<u64>,
    /// Segments of the outlines of the texts in one metafile picture.
    pub svg_text_segments: Option<u64>,
    /// Pixels of the pictures inside one metafile picture.
    pub svg_image_pixels: Option<u64>,
    /// Characters of a name or setting in a Word file.
    pub word_name_chars: Option<u64>,
    /// Tab stops of a paragraph or style, and levels of a list, in a Word file.
    pub word_tab_stops: Option<u64>,
    /// Paths of one custom shape in a Word file.
    pub word_shape_paths: Option<u64>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            xml_depth: 256,
            xml_name: Some(256),
            xml_value: Some(16 << 20),
            xml_text: Some(16 << 20),
            xml_attributes: Some(256),
            xml_namespaces: Some(256),
            part_elements: Some(20_000_000),
            file_elements: Some(60_000_000),
            file_work: Some(2_000_000_000),
            file_memory: Some(1 << 30),
            page_work: Some(500_000_000),
            page_memory: Some(256 << 20),
            path_squares: Some(1 << 22),
            path_dashes: Some(100_000),
            svg_text_segments: Some(1 << 21),
            svg_image_pixels: Some(1 << 26),
            word_name_chars: Some(255),
            word_tab_stops: Some(64),
            word_shape_paths: Some(1_024),
        }
    }
}

impl Limits {
    /// No limit but the depth.
    pub const OFF: Self = Self {
        xml_depth: 256,
        xml_name: None,
        xml_value: None,
        xml_text: None,
        xml_attributes: None,
        xml_namespaces: None,
        part_elements: None,
        file_elements: None,
        file_work: None,
        file_memory: None,
        page_work: None,
        page_memory: None,
        path_squares: None,
        path_dashes: None,
        svg_text_segments: None,
        svg_image_pixels: None,
        word_name_chars: None,
        word_tab_stops: None,
        word_shape_paths: None,
    };
}

/// Why a result is partial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    XmlDepth,
    XmlName,
    XmlValue,
    XmlText,
    XmlAttributes,
    XmlNamespaces,
    PartElements,
    FileElements,
    Work,
    Memory,
    PathSquares,
    PathDashes,
    SvgTextSegments,
    SvgImagePixels,
    /// Something was left out by the caller's own rule.
    LeftOut,
}

impl Reason {
    pub const ALL: [Self; 15] = [
        Self::XmlDepth,
        Self::XmlName,
        Self::XmlValue,
        Self::XmlText,
        Self::XmlAttributes,
        Self::XmlNamespaces,
        Self::PartElements,
        Self::FileElements,
        Self::Work,
        Self::Memory,
        Self::PathSquares,
        Self::PathDashes,
        Self::SvgTextSegments,
        Self::SvgImagePixels,
        Self::LeftOut,
    ];

    const fn bit(self) -> u16 {
        1 << self as u8
    }
}

/// What a scope used, and what it had to stop for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub work: u64,
    /// The most bytes held at once.
    pub peak_memory: u64,
    pub elements: u64,
    reasons: u16,
}

impl Report {
    pub fn is_partial(&self) -> bool {
        self.reasons != 0
    }

    pub fn reasons(&self) -> impl Iterator<Item = Reason> + use<> {
        let set = self.reasons;
        Reason::ALL.into_iter().filter(move |r| set & r.bit() != 0)
    }
}

/// The budget is spent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spent;

impl fmt::Display for Spent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the budget of work or memory is spent")
    }
}

impl std::error::Error for Spent {}

/// A budget being spent. `work_left` is one more than what may still be
/// charged, so that 0 refuses everything.
#[derive(Clone, Copy)]
struct Meter {
    limits: Limits,
    work_start: u64,
    work_left: u64,
    /// The work left when the scope stopped.
    work_at_stop: Option<u64>,
    memory_max: u64,
    memory: u64,
    peak_memory: u64,
    elements_start: u64,
    elements_left: u64,
    reasons: u16,
    /// Whether [`file`] is open.
    open: bool,
}

const CLOSED: Meter = Meter {
    limits: Limits::OFF,
    work_start: u64::MAX,
    work_left: u64::MAX,
    work_at_stop: None,
    memory_max: u64::MAX,
    memory: 0,
    peak_memory: 0,
    elements_start: u64::MAX,
    elements_left: u64::MAX,
    reasons: 0,
    open: false,
};

thread_local! {
    static MISSING: RefCell<BTreeSet<char>> = const { RefCell::new(BTreeSet::new()) };
}

/// Whether a font has to have a glyph for `ch`.
pub fn has_a_glyph(ch: char) -> bool {
    !(ch.is_control()
        || ch.is_whitespace()
        || matches!(ch as u32, 0x200b..=0x200f | 0x2028..=0x202e | 0x2060..=0x206f | 0xfe00..=0xfe0f | 0xfeff))
}

/// Notes that no face draws `ch`. Characters that need no glyph are passed over.
pub fn missing_glyph(ch: char) {
    if has_a_glyph(ch) {
        MISSING.with_borrow_mut(|set| set.insert(ch));
    }
}

/// The characters drawn on this thread since the last call that no face
/// covers. A caller that gets one can register a face with it and draw again.
pub fn take_missing_glyphs() -> BTreeSet<char> {
    MISSING.take()
}

thread_local! {
    /// Apart from the rest: what hot loops touch. They stand for `work_left`
    /// and `elements_left`, which are out of date in `METER`.
    static WORK: Cell<u64> = const { Cell::new(u64::MAX) };
    static ELEMENTS: Cell<u64> = const { Cell::new(u64::MAX) };
    static METER: Cell<Meter> = const { Cell::new(CLOSED) };
}

fn load() -> Meter {
    let mut meter = METER.get();
    meter.work_left = WORK.get();
    meter.elements_left = ELEMENTS.get();
    meter
}

fn store(meter: Meter) {
    WORK.set(meter.work_left);
    ELEMENTS.set(meter.elements_left);
    METER.set(meter);
}

impl Meter {
    fn stop(&mut self, reason: Reason) {
        self.reasons |= reason.bit();
        if self.work_at_stop.is_none() {
            self.work_at_stop = Some(self.work_left);
        }
        self.work_left = 0;
    }

    fn used(&self) -> u64 {
        self.work_start - self.work_at_stop.unwrap_or(self.work_left)
    }

    fn report(&self) -> Report {
        Report {
            work: self.used(),
            peak_memory: self.peak_memory,
            elements: self.elements_start - self.elements_left,
            reasons: self.reasons,
        }
    }
}

/// Puts the outer meter back, also when `f` panics.
struct Restore(Meter);

impl Drop for Restore {
    fn drop(&mut self) {
        store(self.0);
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    File,
    Share,
    Page,
}

fn scope<R>(
    limits: Limits,
    work: u64,
    memory: u64,
    kind: Kind,
    f: impl FnOnce() -> R,
) -> (R, Report) {
    let outer = load();
    let work_start = work.saturating_add(1).min(outer.work_left);
    let elements = match kind {
        Kind::File => limits.file_elements.unwrap_or(u64::MAX),
        Kind::Share | Kind::Page => u64::MAX,
    };
    let elements_start = elements.min(outer.elements_left);
    // With nothing left outside, nothing is done in here.
    let reasons = if work_start == 0 {
        Reason::Work.bit()
    } else {
        0
    };
    store(Meter {
        limits,
        work_start,
        work_left: work_start,
        work_at_stop: None,
        memory_max: memory.min(outer.memory_max.saturating_sub(outer.memory)),
        memory: 0,
        peak_memory: 0,
        elements_start,
        elements_left: elements_start,
        reasons,
        open: true,
    });
    let mut restore = Restore(outer);
    let result = f();
    let inner = load();
    let outer = &mut restore.0;
    if outer.open {
        outer.peak_memory = outer
            .peak_memory
            .max(outer.memory.saturating_add(inner.peak_memory));
        outer.elements_left -= inner.elements_start - inner.elements_left;
        outer.work_left = outer.work_left.saturating_sub(inner.used());
        outer.reasons |= inner.reasons;
        if kind == Kind::Share {
            outer.memory = outer.memory.saturating_add(inner.memory);
        }
    }
    (result, inner.report())
}

/// Runs `f`, which reads and draws one file, under `limits`. Inside another
/// [`file`], what it uses is also taken from that one.
pub fn file<R>(limits: Limits, f: impl FnOnce() -> R) -> (R, Report) {
    scope(
        limits,
        limits.file_work.unwrap_or(u64::MAX),
        limits.file_memory.unwrap_or(u64::MAX),
        Kind::File,
        f,
    )
}

/// `n` less its `part`th, nothing off when there is no limit.
fn less(n: u64, part: u64) -> u64 {
    if n == u64::MAX { n } else { n - n / part }
}

/// [`prepare`] for a reader that charges the memory of an item, as it reads it,
/// with all that is made of it later: an eighth of the memory is left.
pub fn prepare_all<R>(f: impl FnOnce() -> R) -> (R, Report) {
    let now = load();
    scope(
        now.limits,
        less(now.work_left, 2),
        less(now.memory_max.saturating_sub(now.memory), 8),
        Kind::Share,
        f,
    )
}

/// Runs `f`, which reads one part of a file, with all but a sixteenth of the
/// memory that is left: when it is refused more, the others can still be read.
/// The memory it charged stays charged.
pub fn part<R>(f: impl FnOnce() -> R) -> R {
    let now = load();
    let memory = less(now.memory_max.saturating_sub(now.memory), 16);
    scope(now.limits, u64::MAX, memory, Kind::Share, f).0
}

/// Runs `f`, which reads the file and lays it out, with at most half of the
/// work and memory that are left: the pages it made can still be drawn when it
/// had to stop. The memory it charged stays charged.
pub fn prepare<R>(f: impl FnOnce() -> R) -> (R, Report) {
    let now = load();
    let half = |n: u64| if n == u64::MAX { n } else { n / 2 };
    scope(
        now.limits,
        half(now.work_left),
        half(now.memory_max.saturating_sub(now.memory)),
        Kind::Share,
        f,
    )
}

/// Runs `f`, which draws one page, slide or sheet. Its memory is given back
/// afterwards; a page that spends its budget does not stop the next one.
pub fn page<R>(f: impl FnOnce() -> R) -> (R, Report) {
    let limits = load().limits;
    scope(
        limits,
        limits.page_work.unwrap_or(u64::MAX),
        limits.page_memory.unwrap_or(u64::MAX),
        Kind::Page,
        f,
    )
}

/// Runs `f`, whose result is dropped before more of its kind is made: the memory
/// it charged is given back.
pub fn passing<R>(f: impl FnOnce() -> R) -> R {
    let now = load();
    scope(now.limits, u64::MAX, u64::MAX, Kind::Page, f).0
}

/// Charges `units` of work. `false`: the budget is spent, stop here and keep
/// what is done. A unit is about one visit of a small item.
#[inline]
#[must_use = "a refused charge must stop the work"]
pub fn work(units: u64) -> bool {
    let left = WORK.get();
    if units < left {
        WORK.set(left - units);
        true
    } else {
        refused(Reason::Work)
    }
}

/// Charges `bytes` that stay until the scope ends. `false`: do not allocate them.
#[must_use = "a refused charge must stop the allocation"]
pub fn memory(bytes: u64) -> bool {
    let mut meter = load();
    if meter.work_left == 0 {
        return refused(Reason::Memory);
    }
    let held = meter.memory.saturating_add(bytes);
    if held > meter.memory_max {
        return refused(Reason::Memory);
    }
    meter.memory = held;
    meter.peak_memory = meter.peak_memory.max(held);
    store(meter);
    true
}

/// Bytes charged until this is dropped.
#[derive(Debug)]
pub struct Held(u64);

/// Charges `bytes` for as long as the result lives, for a surface or a decoded
/// picture. Drop it in the scope that made it.
pub fn hold(bytes: u64) -> Result<Held, Spent> {
    if memory(bytes) {
        Ok(Held(bytes))
    } else {
        Err(Spent)
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut meter = load();
        meter.memory = meter.memory.saturating_sub(self.0);
        store(meter);
    }
}

/// [`work`] for a function that returns a `Result`.
#[inline]
pub fn check(units: u64) -> Result<(), Spent> {
    if work(units) { Ok(()) } else { Err(Spent) }
}

/// `items`, one unit of work each, up to where the budget ends. Not for a loop
/// whose output is indexed by the position of the input.
pub fn each<I: IntoIterator>(items: I) -> impl Iterator<Item = I::Item> {
    items.into_iter().take_while(|_| work(1))
}

/// Whether the budget of this scope is spent.
#[inline]
pub fn stopped() -> bool {
    WORK.get() == 0
}

/// Marks the result as partial without stopping.
pub fn left_out(reason: Reason) {
    let mut meter = load();
    meter.reasons |= reason.bit();
    store(meter);
}

/// Adds what a scope on another thread used, which ended, to the scope open on
/// this one.
pub fn add(report: Report) {
    let mut meter = load();
    if !meter.open {
        return;
    }
    meter.reasons |= report.reasons;
    meter.peak_memory = meter
        .peak_memory
        .max(meter.memory.saturating_add(report.peak_memory));
    meter.elements_left = meter.elements_left.saturating_sub(report.elements);
    if meter.work_left > report.work {
        meter.work_left -= report.work;
    } else if meter.work_left != 0 {
        meter.work_left = 1;
        meter.stop(Reason::Work);
    }
    store(meter);
}

#[cold]
fn refused(reason: Reason) -> bool {
    let mut meter = load();
    // Once stopped, the first reason is the one that counts.
    if meter.work_left != 0 {
        meter.stop(reason);
        store(meter);
    }
    false
}

/// The first `limit` of `items`. When there are more, the result is partial.
pub fn up_to<I: IntoIterator>(limit: Option<u64>, items: I) -> impl Iterator<Item = I::Item> {
    let mut left = limit.unwrap_or(u64::MAX);
    items.into_iter().take_while(move |_| {
        if left == 0 {
            left_out(Reason::LeftOut);
            return false;
        }
        left -= 1;
        true
    })
}

/// The limits in force, the defaults when no file is open.
pub fn limits() -> Limits {
    let meter = METER.get();
    if meter.open {
        meter.limits
    } else {
        Limits::default()
    }
}

/// Counts elements read for the file. `false` past the limit.
pub(crate) fn element() -> bool {
    match ELEMENTS.get().checked_sub(1) {
        Some(left) => {
            ELEMENTS.set(left);
            true
        }
        None => {
            left_out(Reason::FileElements);
            false
        }
    }
}

/// For the `set_hook` of the copied `progress` modules, whose loops already call
/// `tick`: `EVERY` is their number of ticks between two calls.
pub fn progress<const EVERY: u64>() {
    let _ = work(EVERY);
}

#[cfg(test)]
mod tests;
