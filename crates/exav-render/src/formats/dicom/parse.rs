//! The data set as a tree of elements that point into the file's bytes.

use exav_unpack::dicom::{UNDEFINED, header};

use super::dict;

/// Most sequences inside one another.
const MAX_DEPTH: u32 = 16;

pub(super) const PIXEL_DATA: u32 = 0x7FE0_0010;
const ITEM: u32 = 0xFFFE_E000;
const ITEM_END: u32 = 0xFFFE_E00D;
const SEQUENCE_END: u32 = 0xFFFE_E0DD;

/// How the bytes of a data set are written.
#[derive(Clone, Copy, Debug)]
pub(super) struct Encoding {
    pub explicit: bool,
    pub big: bool,
}

#[derive(Debug, Default)]
pub(super) struct Set {
    pub elements: Vec<Element>,
}

#[derive(Debug)]
pub(super) struct Element {
    pub tag: u32,
    /// `[0, 0]` when neither the file nor the dictionary says.
    pub vr: [u8; 2],
    /// The value within the data set's bytes.
    pub start: usize,
    pub len: usize,
    /// The items of a sequence.
    pub items: Vec<Set>,
    /// The fragments of encapsulated pixel data, the offset table first, each
    /// with where its item starts.
    pub fragments: Vec<Fragment>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Fragment {
    pub item: usize,
    pub start: usize,
    pub len: usize,
}

impl Set {
    pub(super) fn get(&self, tag: u32) -> Option<&Element> {
        self.elements.iter().find(|e| e.tag == tag)
    }

    /// The first item of the sequence `tag`.
    pub(super) fn item(&self, tag: u32) -> Option<&Set> {
        self.get(tag)?.items.first()
    }
}

pub(super) struct Parser<'a> {
    pub data: &'a [u8],
    /// Elements and items that may still be read; `usize::MAX` for no limit.
    pub left: usize,
    /// The file ends inside an element, or what follows one is not an element.
    pub cut: bool,
    /// [`Self::left`] ran out.
    pub over: bool,
}

impl Parser<'_> {
    fn count(&mut self) -> bool {
        if self.left == 0 {
            self.over = true;
            return false;
        }
        self.left -= 1;
        true
    }

    /// The elements from `pos` to `end`, or to the delimiter that ends an item.
    /// Returns the set and where it ended.
    pub(super) fn set(
        &mut self,
        mut pos: usize,
        end: usize,
        enc: Encoding,
        depth: u32,
    ) -> (Set, usize) {
        let mut set = Set::default();
        while pos < end {
            let Some(h) = self
                .data
                .get(pos..end)
                .and_then(|d| header(d, enc.explicit, enc.big))
            else {
                self.cut = true;
                return (set, end);
            };
            let tag = u32::from(h.group) << 16 | u32::from(h.element);
            let at = pos + h.size;
            if tag == ITEM_END || tag == SEQUENCE_END {
                return (set, at);
            }
            // An item tag or a delimiter out of place: not a data set.
            if h.group == 0xFFFE {
                self.cut = true;
                return (set, end);
            }
            if !self.count() {
                return (set, end);
            }
            let vr = if h.vr == [0, 0] {
                dict::lookup(tag).map_or([0, 0], |(vr, _)| {
                    let b = vr.as_bytes();
                    [b[0], b[1]]
                })
            } else {
                h.vr
            };
            let mut e = Element {
                tag,
                vr,
                start: at,
                len: 0,
                items: Vec::new(),
                fragments: Vec::new(),
            };
            if h.len == UNDEFINED {
                if tag == PIXEL_DATA && vr != *b"SQ" {
                    pos = self.fragments(&mut e, at, end, enc.big);
                } else {
                    // An undefined length is a sequence; written as `UN` its
                    // items are implicit VR little endian.
                    let inner = if vr == *b"UN" {
                        Encoding {
                            explicit: false,
                            big: false,
                        }
                    } else {
                        enc
                    };
                    e.vr = *b"SQ";
                    pos = self.items(&mut e, at, end, inner, depth);
                }
                e.len = pos.saturating_sub(at);
                set.elements.push(e);
                continue;
            }
            let len = usize::try_from(h.len).unwrap_or(usize::MAX);
            let held = len.min(end - at);
            if held < len {
                self.cut = true;
            }
            e.len = held;
            let value = self.data.get(at..at + held).unwrap_or_default();
            let item_first = value.starts_with(&[0xFE, 0xFF, 0x00, 0xE0]);
            if vr == *b"SQ" || (vr == [0, 0] && item_first) {
                e.vr = *b"SQ";
                self.items(&mut e, at, at + held, enc, depth);
            }
            set.elements.push(e);
            pos = at + held;
        }
        (set, pos)
    }

    /// The items of a sequence from `pos`, until `end` or its delimiter.
    fn items(
        &mut self,
        e: &mut Element,
        mut pos: usize,
        end: usize,
        enc: Encoding,
        depth: u32,
    ) -> usize {
        while pos < end {
            let Some(h) = self
                .data
                .get(pos..end)
                .and_then(|d| header(d, false, enc.big))
            else {
                self.cut = true;
                return end;
            };
            let tag = u32::from(h.group) << 16 | u32::from(h.element);
            let at = pos + h.size;
            match tag {
                SEQUENCE_END => return at,
                ITEM => {}
                _ => {
                    self.cut = true;
                    return end;
                }
            }
            if depth >= MAX_DEPTH || !self.count() {
                self.cut |= depth >= MAX_DEPTH;
                return end;
            }
            if h.len == UNDEFINED {
                let (set, next) = self.set(at, end, enc, depth + 1);
                e.items.push(set);
                pos = next;
            } else {
                let len = usize::try_from(h.len).unwrap_or(usize::MAX);
                let stop = at.saturating_add(len).min(end);
                let (set, _) = self.set(at, stop, enc, depth + 1);
                e.items.push(set);
                pos = stop;
            }
        }
        pos
    }

    /// The fragments of encapsulated pixel data.
    fn fragments(&mut self, e: &mut Element, mut pos: usize, end: usize, big: bool) -> usize {
        while pos < end {
            let Some(h) = self.data.get(pos..end).and_then(|d| header(d, false, big)) else {
                self.cut = true;
                return end;
            };
            let tag = u32::from(h.group) << 16 | u32::from(h.element);
            let at = pos + h.size;
            if tag == SEQUENCE_END {
                return at;
            }
            if tag != ITEM || h.len == UNDEFINED || !self.count() {
                self.cut = true;
                return end;
            }
            let len = usize::try_from(h.len).unwrap_or(usize::MAX);
            // A fragment cut short is the last, and no delimiter follows it.
            let held = len.min(end - at);
            e.fragments.push(Fragment {
                item: pos,
                start: at,
                len: held,
            });
            pos = at + held;
        }
        // No delimiter: the file ends inside the pixel data.
        self.cut = true;
        pos
    }
}
