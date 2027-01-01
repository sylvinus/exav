//! exav's own: the measured pieces of a line, one a cluster, as one text. A page
//! of small print has a million of them, and each passes from the measured
//! blocks to the display list through three forms.

use std::fmt::Write;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Slice {
    pub run: u32,
    pub start: u32,
    pub end: u32,
    pub advance: f64,
    pub level: u8,
    pub visual: u32,
    pub logical: u32,
}

pub(crate) fn pack(slices: impl Iterator<Item = Slice>) -> String {
    let mut packed = String::new();
    for s in slices {
        // Writing to a string does not fail.
        let _ = write!(
            packed,
            "{} {} {} {} {} {} {};",
            s.run, s.start, s.end, s.advance, s.level, s.visual, s.logical
        );
    }
    packed.shrink_to_fit();
    packed
}

/// The slices [`pack`] wrote.
pub(crate) fn unpack(packed: &str) -> impl Iterator<Item = Slice> + '_ {
    packed.split_terminator(';').filter_map(|slice| {
        let mut fields = slice.split(' ');
        Some(Slice {
            run: fields.next()?.parse().ok()?,
            start: fields.next()?.parse().ok()?,
            end: fields.next()?.parse().ok()?,
            advance: fields.next()?.parse().ok()?,
            level: fields.next()?.parse().ok()?,
            visual: fields.next()?.parse().ok()?,
            logical: fields.next()?.parse().ok()?,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slices_are_read_as_they_were_written() {
        let slice = |run, advance| Slice {
            run,
            start: 1,
            end: u32::MAX,
            advance,
            level: 1,
            visual: 7,
            logical: 9,
        };
        let all = [slice(0, 7.10889), slice(3, 0.1 + 0.2), slice(4, -1e-9)];
        let packed = pack(all.into_iter());
        assert!(unpack(&packed).eq(all));
        assert_eq!(unpack("").count(), 0);
    }
}
