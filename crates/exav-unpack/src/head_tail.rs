//! What a stream that was read to its end is, from its start and its end: the
//! checks of [`crate::detect`] that read the end of an object (a VHD footer, an
//! end record behind a prefix) run on what a reader kept of a member decoded as
//! it was read, and the rest of it is not there.

use std::borrow::Cow;
use std::cell::Cell;

use crate::source::ByteSource;
use crate::{Settled, detect};

/// An object of which the first and the last bytes are held. A read of what
/// is between them is short, as one past the end of an object is, and is told.
struct HeadTail<'a> {
    head: &'a [u8],
    tail: &'a [u8],
    len: usize,
    /// A read asked for bytes that are not held.
    reached_gap: Cell<bool>,
}

impl HeadTail<'_> {
    /// Where `tail` starts in the object.
    fn tail_at(&self) -> usize {
        self.len - self.tail.len()
    }
}

impl ByteSource for HeadTail<'_> {
    fn len(&self) -> usize {
        self.len
    }

    fn window(&self, off: usize, len: usize) -> Cow<'_, [u8]> {
        let off = off.min(self.len);
        let end = off.saturating_add(len).min(self.len);
        let (held, tail_at) = (self.head.len(), self.tail_at());
        if off == end {
            Cow::Borrowed(&[])
        } else if end <= held {
            Cow::Borrowed(&self.head[off..end])
        } else if off >= tail_at {
            Cow::Borrowed(&self.tail[off - tail_at..end - tail_at])
        } else if off < held && tail_at == held {
            // The two meet: one run.
            let mut both = self.head[off..].to_vec();
            both.extend_from_slice(&self.tail[..end - tail_at]);
            Cow::Owned(both)
        } else {
            self.reached_gap.set(true);
            Cow::Borrowed(self.head.get(off..).unwrap_or(&[]))
        }
    }

    fn identity(&self) -> (usize, usize) {
        (self.head.as_ptr() as usize, self.len)
    }
}

/// What [`detect`] makes of a stream of `head` and `rest_len` more bytes, of
/// which `tail` is the last (or all, when it is no longer). A format found is
/// one. No format is a stream that is not one when no check asked for the
/// bytes between, and `Unsettled` when one did.
pub(crate) fn detect_stream(head: &[u8], tail: &[u8], rest_len: u64) -> Settled {
    let Ok(len) = usize::try_from(head.len() as u64 + rest_len) else {
        return Settled::Unsettled;
    };
    let src = HeadTail {
        head,
        tail: &tail[tail.len().saturating_sub(len - head.len())..],
        len,
        reached_gap: Cell::new(false),
    };
    match detect(&src) {
        Some(format) => Settled::Is(format),
        None if src.reached_gap.get() => Settled::Unsettled,
        None => Settled::Not,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream is a container if its two ends say so, and not one if they do
    /// not and no check asked for the middle.
    #[test]
    fn a_stream_is_told_by_its_two_ends() {
        let ends = |data: &[u8]| {
            let head = &data[..crate::DETECT_HEAD];
            let rest = &data[crate::DETECT_HEAD..];
            let kept = rest.len().min(crate::DETECT_HEAD);
            detect_stream(head, &rest[rest.len() - kept..], rest.len() as u64)
        };
        let long = crate::DETECT_HEAD * 3;
        let mut vhd = vec![b'.'; long];
        vhd.extend_from_slice(b"conectix");
        vhd.extend_from_slice(&[0; 504]);
        assert_eq!(ends(&vhd), Settled::Is(crate::Format::Vhd));
        assert_eq!(ends(&vec![b'.'; long]), Settled::Not);
    }

    /// The window of the object read through its two ends is the object's, as
    /// far as they hold it, and short where they do not.
    #[test]
    fn a_window_is_the_objects_where_the_ends_hold_it() {
        let data: Vec<u8> = (0..100u8).collect();
        let held = HeadTail {
            head: &data[..30],
            tail: &data[70..],
            len: 100,
            reached_gap: Cell::new(false),
        };
        assert_eq!(*held.window(0, 30), data[..30]);
        assert_eq!(*held.window(70, 99), data[70..]);
        assert_eq!(*held.window(90, 50), data[90..]);
        assert!(!held.reached_gap.get());
        assert_eq!(*held.window(20, 30), data[20..30]);
        assert!(held.reached_gap.get());
        held.reached_gap.set(false);
        assert!(held.window(40, 10).is_empty());
        assert!(held.reached_gap.get());
        // Nothing between them: one object.
        let whole = HeadTail {
            head: &data[..50],
            tail: &data[50..],
            len: 100,
            reached_gap: Cell::new(false),
        };
        assert_eq!(*whole.window(40, 30), data[40..70]);
        assert!(!whole.reached_gap.get());
    }
}
