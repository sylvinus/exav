//! The pictures a file stores: JPEG (the Exif thumbnail, the pictures of a
//! multi-picture file, any other stream), TIFF (every directory after the
//! first, each as a TIFF file of its own) and the camera RAW files (every
//! preview). Each picture is a member, so that whatever scans a member scans
//! it: a typed signature, a hash, a QR code.
//!
//! The readers are public (`exav_unpack::raw`), so that exav-render shows the
//! preview of a RAW file with the same code that lists it. A member that is a
//! range of the file is handed over as it lies there; a directory of a TIFF
//! file is written as a small header and the strips it lists, read from where
//! they are.

use std::cell::RefCell;
use std::io::{self, Read};

use crate::source::{ByteSource, Reader};
use crate::stream::{MemberMeta, Visit, emit_range, emit_stream};
use crate::{Budget, LimitHit};

mod bmff;
mod jpeg;
pub mod raw;
mod tiff;

#[cfg(test)]
mod tests;

pub use jpeg::{Segment, Segments};
pub use tiff::{Dir, Header, Ifd, Val};

/// What a search through a file's structure spends, told to whoever asked
/// for it, who says whether to go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cost {
    /// A directory was read.
    Directory,
    /// Bytes were examined: headers, or an image's data to find its end.
    Examined(u64),
}

/// Takes the [`Cost`] of a search as it goes, and says whether to go on.
pub type Meter<'a> = &'a mut dyn FnMut(Cost) -> bool;

/// What the walk of one file has: its budget, its visitor, how it ended.
struct State<'a, 'v> {
    src: &'a dyn ByteSource,
    budget: &'a mut Budget,
    visit: Visit<'v, ()>,
    /// The visitor stopped the walk.
    stopped: bool,
    /// A budget ran out.
    err: Option<LimitHit>,
}

impl<'a, 'v> State<'a, 'v> {
    fn new(src: &'a dyn ByteSource, budget: &'a mut Budget, visit: Visit<'v, ()>) -> Self {
        State {
            src,
            budget,
            visit,
            stopped: false,
            err: None,
        }
    }

    fn live(&self) -> bool {
        !self.stopped && self.err.is_none()
    }

    /// The cost of a search: a directory is a member of the file's budget, the
    /// bytes examined are scanned bytes.
    fn cost(&mut self, cost: Cost) -> bool {
        if !self.live() {
            return false;
        }
        let spent = match cost {
            Cost::Directory => self.budget.count_entry(),
            Cost::Examined(n) => self.budget.charge_scan(n),
        };
        self.settle(spent)
    }

    fn settle(&mut self, r: Result<(), LimitHit>) -> bool {
        match r {
            Ok(()) => true,
            Err(e) => {
                self.err = Some(e);
                false
            }
        }
    }

    fn done(&mut self, r: Result<Option<()>, LimitHit>) -> bool {
        match r {
            Ok(None) => true,
            Ok(Some(())) => {
                self.stopped = true;
                false
            }
            Err(e) => {
                self.err = Some(e);
                false
            }
        }
    }

    /// The `len` bytes at `at` of the file, as a member.
    fn range(&mut self, name: String, at: usize, len: usize) -> bool {
        if !self.live() {
            return false;
        }
        let r = self.budget.count_entry().and_then(|()| {
            let mut meta = MemberMeta {
                name,
                comp_size: len as u64,
                size: Some(len as u64),
                ..MemberMeta::default()
            };
            let mut rd = Reader::range(self.src, at, at.saturating_add(len));
            emit_range(
                &mut meta,
                (at as u64, len as u64),
                &mut rd,
                self.budget,
                self.visit,
            )
        });
        self.done(r)
    }

    /// A directory of the TIFF file as a TIFF file of its own.
    fn page(&mut self, name: String, page: tiff::Page) -> bool {
        if !self.live() {
            return false;
        }
        let len = page.len();
        let r = self.budget.count_entry().and_then(|()| {
            let meta = MemberMeta {
                name,
                comp_size: len,
                size: Some(len),
                ..MemberMeta::default()
            };
            let mut rd = PageReader {
                src: self.src,
                head: page.head,
                at: 0,
                parts: page.parts.into_iter(),
                part: None,
            };
            emit_stream(&meta, &mut rd, self.budget, self.visit)
        });
        self.done(r)
    }

    /// A picture the walk recognised and cannot give: said, so that the scan
    /// is not complete.
    fn unreadable(&mut self, name: String, why: &'static str) -> bool {
        if !self.live() {
            return false;
        }
        let r = self.budget.count_entry().map(|()| {
            let meta = MemberMeta {
                name,
                comp_size: 0,
                unsupported: Some(why),
                reason_kind: Some(crate::tree::ReasonKind::Unsupported),
                ..MemberMeta::default()
            };
            (self.visit)(&meta, None, self.budget)
        });
        match r {
            Ok(stop) => self.done(Ok(stop)),
            Err(e) => self.done(Err(e)),
        }
    }

    fn finish(self) -> Result<Option<()>, LimitHit> {
        match self.err {
            Some(e) => Err(e),
            None => Ok(self.stopped.then_some(())),
        }
    }
}

/// The bytes of a [`tiff::Page`]: its head, then the strips from the file.
struct PageReader<'a> {
    src: &'a dyn ByteSource,
    head: Vec<u8>,
    at: usize,
    parts: std::vec::IntoIter<(usize, usize)>,
    part: Option<Reader<'a>>,
}

impl Read for PageReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.at < self.head.len() {
            let n = buf.len().min(self.head.len() - self.at);
            buf[..n].copy_from_slice(&self.head[self.at..self.at + n]);
            self.at += n;
            return Ok(n);
        }
        loop {
            let Some(part) = self.part.as_mut() else {
                let Some((from, to)) = self.parts.next() else {
                    return Ok(0);
                };
                self.part = Some(Reader::range(self.src, from, to));
                continue;
            };
            match part.read(buf)? {
                0 => self.part = None,
                n => return Ok(n),
            }
        }
    }
}

/// Bytes of tables a directory walk may hold, for a budget.
fn table_cap(budget: &Budget) -> usize {
    usize::try_from(budget.limits().max_buffer_bytes).unwrap_or(usize::MAX)
}

/// A JPEG file: the pictures it stores beside its own.
pub(crate) fn walk_jpeg(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let cap = table_cap(budget);
    let state = RefCell::new(State::new(src, budget, visit));
    let mut named = 0usize;
    jpeg::stored(
        src,
        cap,
        &mut |c| state.borrow_mut().cost(c),
        &mut |kind, at, len| {
            named += 1;
            let name = match kind {
                jpeg::Stored::Thumbnail => "thumbnail.jpg".to_string(),
                jpeg::Stored::Multi(k) => format!("multi-picture-{}.jpg", k + 1),
                jpeg::Stored::Embedded => format!("embedded-{named}.jpg"),
            };
            state.borrow_mut().range(name, at, len)
        },
    );
    state.into_inner().finish()
}

/// A camera RAW file that is not a TIFF structure: its previews.
pub(crate) fn walk_raw(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let kind = match raw::sniff(&src.window(0, 16)) {
        raw::Head::Family(kind) if !kind.is_tiff() => kind,
        _ => return Ok(None),
    };
    let state = RefCell::new(State::new(src, budget, visit));
    let mut named = 0usize;
    raw::pictures(
        src,
        kind,
        None,
        &mut |c| state.borrow_mut().cost(c),
        &mut |c| {
            named += 1;
            give(&state, c, named, None)
        },
    );
    state.into_inner().finish()
}

/// A picture of a RAW file, as a member: a JPEG stream where it lies, or the
/// uncompressed directory of `scan` it is from, written as a TIFF file.
fn give(
    state: &RefCell<State<'_, '_>>,
    c: raw::Candidate,
    n: usize,
    scan: Option<&raw::Scan>,
) -> bool {
    let mut st = state.borrow_mut();
    match c.source {
        raw::Source::Jpeg { at, len } => st.range(format!("preview-{n}.jpg"), at, len),
        raw::Source::Samples(strips) => {
            let name = format!("preview-{n}.tif");
            let page = scan.and_then(|s| {
                let ifd = s.ifds.get(strips.ifd)?;
                let rd = tiff::Rd {
                    src: st.src,
                    base: 0,
                    le: s.header.le,
                };
                tiff::page(&rd, ifd, table_cap(st.budget))
            });
            match page {
                Some(page) => st.page(name, page),
                None => st.unreadable(name, UNREADABLE),
            }
        }
    }
}

/// Why a directory of a TIFF file is not given as a picture.
const UNREADABLE: &str =
    "a TIFF directory that lists its strips or tiles and cannot be given as a file";

/// A TIFF file, or a camera RAW file that is one: its pictures.
///
/// A RAW file gives every preview it carries. A plain TIFF gives each
/// directory after the first that holds an image, as a TIFF file of its own,
/// or as the JPEG stream where its image is one.
pub(crate) fn walk_tiff(
    src: &dyn ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let cap = table_cap(budget);
    let head = src.window(0, 16).into_owned();
    let state = RefCell::new(State::new(src, budget, visit));
    let scan = raw::scan(src, cap, &mut |c| state.borrow_mut().cost(c));
    let Some(scan) = scan.filter(|s| !s.stopped) else {
        return state.into_inner().finish();
    };
    let mut named = 0usize;
    if let Some((kind, evidence)) = raw::classify(&head, &scan.ifds) {
        raw::pictures(
            src,
            kind,
            Some(&scan),
            &mut |c| state.borrow_mut().cost(c),
            &mut |c| {
                named += 1;
                give(&state, c, named, Some(&scan))
            },
        );
        // A file with a maker's name and no preview is a plain TIFF.
        if named > 0 || evidence == raw::Evidence::Strong {
            return state.into_inner().finish();
        }
    }
    let rd = tiff::Rd {
        src,
        base: 0,
        le: scan.header.le,
    };
    for (k, ifd) in scan.ifds.iter().enumerate().skip(1) {
        let has_image = ifd.width.is_some_and(|w| w > 0)
            && ifd.height.is_some_and(|h| h > 0)
            && (!ifd.chunks.is_empty() || ifd.chunks_lost);
        let jpeg = raw::jpeg_of(src, ifd, &mut |c| state.borrow_mut().cost(c));
        let next = if let Some(c) = jpeg {
            match c.source {
                raw::Source::Jpeg { at, len } => {
                    named += 1;
                    state
                        .borrow_mut()
                        .range(format!("preview-{named}.jpg"), at, len)
                }
                raw::Source::Samples(_) => true,
            }
        } else if has_image {
            let name = format!("ifd-{k}.tif");
            match tiff::page(&rd, ifd, cap) {
                Some(page) => state.borrow_mut().page(name, page),
                None => state.borrow_mut().unreadable(name, UNREADABLE),
            }
        } else {
            true
        };
        if !next {
            break;
        }
    }
    state.into_inner().finish()
}
