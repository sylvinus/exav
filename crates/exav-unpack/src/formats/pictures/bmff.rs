//! The boxes of an ISO base media file (ISO/IEC 14496-12), read for what a
//! Canon CR3 keeps there that its embedded JPEGs lack: the Exif orientation.
//! It is the TIFF structure in the `CMT1` box of a `uuid` box of `moov`.

use std::cell::Cell;

use super::tiff;
use crate::source::{ByteSource, Sub};

/// The shortest `ftyp` box: size, type, major brand and minor version.
const MIN_FTYP: u32 = 16;

/// An ISO base media file whose major brand is `crx `.
pub fn is_cr3(head: &[u8]) -> bool {
    head.get(4..12) == Some(b"ftypcrx ")
        && head
            .first_chunk::<4>()
            .is_some_and(|s| u32::from_be_bytes(*s) >= MIN_FTYP)
}

/// The orientation (1 to 8) in the first `CMT1` box found in the `uuid`
/// boxes of `moov`. At most `max_boxes` boxes are read, at every level
/// together.
pub fn orientation(src: &dyn ByteSource, max_boxes: usize) -> Option<u8> {
    let budget = Cell::new(max_boxes);
    let moov = Boxes::new(src, 0, src.len(), &budget).find(|b| b.kind == *b"moov")?;
    for uuid in Boxes::new(src, moov.body, moov.end(), &budget).filter(|b| b.kind == *b"uuid") {
        // A `uuid` box names its type with 16 bytes before its content.
        let content = uuid.body + 16;
        if content > uuid.end() {
            continue;
        }
        if let Some(cmt1) =
            Boxes::new(src, content, uuid.end(), &budget).find(|b| b.kind == *b"CMT1")
        {
            return tiff::orientation(&Sub::new(src, cmt1.body, cmt1.len), 0);
        }
    }
    None
}

struct Item {
    kind: [u8; 4],
    /// Where what follows the size, the type and the 64-bit size, when there
    /// is one, is, and how long it is.
    body: usize,
    len: usize,
}

impl Item {
    fn end(&self) -> usize {
        self.body + self.len
    }
}

/// The boxes laid end to end in a range of a source. It ends at the first box
/// that does not fit the range, or when the budget, shared with every other
/// `Boxes` of a file, is spent.
struct Boxes<'a> {
    src: &'a dyn ByteSource,
    at: usize,
    end: usize,
    budget: &'a Cell<usize>,
}

impl<'a> Boxes<'a> {
    fn new(src: &'a dyn ByteSource, from: usize, end: usize, budget: &'a Cell<usize>) -> Self {
        Boxes {
            src,
            at: from,
            end: end.min(src.len()),
            budget,
        }
    }

    fn read(&self) -> Option<(Item, usize)> {
        let head = self.src.window(self.at, 8);
        let head: &[u8; 8] = head.as_ref().try_into().ok()?;
        let kind = [head[4], head[5], head[6], head[7]];
        let rest = self.end.checked_sub(self.at)?;
        let (header, size) = match u32::from_be_bytes([head[0], head[1], head[2], head[3]]) {
            // The box runs to the end of the enclosing one.
            0 => (8, rest),
            // The size is the 64 bits that follow the type.
            1 => {
                let big = self.src.window(self.at + 8, 8);
                let big = u64::from_be_bytes(big.as_ref().try_into().ok()?);
                (16, usize::try_from(big).ok()?)
            }
            n => (8, usize::try_from(n).ok()?),
        };
        if size < header || size > rest {
            return None;
        }
        let item = Item {
            kind,
            body: self.at + header,
            len: size - header,
        };
        Some((item, size))
    }
}

impl Iterator for Boxes<'_> {
    type Item = Item;

    fn next(&mut self) -> Option<Item> {
        let step = match self.budget.get().checked_sub(1) {
            Some(left) => self.read().map(|(item, size)| (item, size, left)),
            None => None,
        };
        let Some((item, size, left)) = step else {
            self.at = self.end;
            return None;
        };
        self.budget.set(left);
        self.at += size;
        Some(item)
    }
}
