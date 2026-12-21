//! Room outside memory for bytes a scan makes, when the host provides it.
//!
//! The library never writes to disk itself. A scan of an object too large to
//! hold makes views of it (its normalised text) and meets members too large to
//! hold, and those have to go somewhere they can be read back at any offset. A
//! host that allows that hands a [`Spill`] in [`crate::ScanOptions::spill`].
//! Without one, a member is decoded again where a read needs it, and what else
//! would have needed it is reported as not fully scanned.
//!
//! The traits are those of [`exav_unpack::spill`], which also has a spill that
//! writes to a directory.

pub(crate) use exav_unpack::spill::Spilled;
pub use exav_unpack::spill::{Spill, SpillReader, SpillWriter};

use std::sync::Arc;

use exav_unpack::spill::SpillBatch;

/// Bytes of a view [`SpillOut::lazy`] holds before it makes its spill file.
const HELD: usize = 1 << 20;

/// Collects the bytes of a normalised view for a spill file.
pub(crate) struct SpillOut {
    state: State,
    last: Option<u8>,
}

enum State {
    /// The spill file is made when the view is [`HELD`] bytes, or is over: a
    /// view cut short (a detection ended the read of the object) makes none.
    Waiting(Arc<dyn Spill>, Vec<u8>),
    Writing(SpillBatch),
    /// The spill file could not be made.
    Failed(String),
}

impl SpillOut {
    pub(crate) fn new(file: Box<dyn SpillWriter>) -> Self {
        SpillOut {
            state: State::Writing(SpillBatch::new(file)),
            last: None,
        }
    }

    /// A view whose spill file is made from `spill` once it is needed.
    pub(crate) fn lazy(spill: Arc<dyn Spill>) -> Self {
        SpillOut {
            state: State::Waiting(spill, Vec::new()),
            last: None,
        }
    }

    /// Make the spill file now, with what is held.
    fn open(&mut self) {
        let State::Waiting(spill, held) = &mut self.state else {
            return;
        };
        self.state = match spill.create() {
            Ok(file) => {
                let mut batch = SpillBatch::new(file);
                batch.write(held);
                State::Writing(batch)
            }
            Err(why) => State::Failed(why),
        };
    }

    /// What was written, to read back.
    pub(crate) fn finish(mut self, cache: (usize, usize)) -> Result<Spilled, String> {
        self.open();
        match self.state {
            State::Writing(batch) => batch.finish(cache),
            State::Failed(why) => Err(why),
            State::Waiting(..) => unreachable!("opened above"),
        }
    }
}

impl crate::normalize::Out for SpillOut {
    #[inline]
    fn push(&mut self, b: u8) {
        match &mut self.state {
            State::Writing(batch) => batch.push(b),
            State::Waiting(_, held) => {
                held.push(b);
                if held.len() >= HELD {
                    self.open();
                }
            }
            State::Failed(_) => {}
        }
        self.last = Some(b);
    }

    fn last(&self) -> Option<u8> {
        self.last
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::byte_source::ByteSource;
    use crate::normalize::Out;

    #[test]
    fn a_view_written_a_byte_at_a_time_reads_back_whole_and_knows_its_last_byte() {
        let spill = exav_unpack::spill::MemSpill::new();
        let mut out = SpillOut::new(spill.create().unwrap());
        assert_eq!(out.last(), None);
        let data: Vec<u8> = (0..3 * crate::byte_source::CHUNK + 1)
            .map(|i| i as u8)
            .collect();
        for &b in &data {
            out.push(b);
        }
        assert_eq!(out.last(), Some(data[data.len() - 1]));
        let back = out.finish((4096, 1 << 20)).unwrap();
        assert_eq!(back.window(0, back.len()), &data[..]);
    }

    /// A view makes its spill file when it holds `HELD` bytes, or when it is
    /// over: one that is dropped before makes none, and either way it reads
    /// back whole.
    #[test]
    fn a_lazy_view_makes_its_file_when_it_needs_one() {
        let made = Arc::new(exav_unpack::spill::MemSpill::new());
        let mut out = SpillOut::lazy(made.clone());
        (0..100u8).for_each(|b| out.push(b));
        assert_eq!((made.made(), out.last()), (0, Some(99)));
        drop(out);
        assert_eq!(made.made(), 0, "cut short, it made no file");
        let mut out = SpillOut::lazy(made.clone());
        (0..100u8).for_each(|b| out.push(b));
        let back = out.finish((4096, 1 << 20)).unwrap();
        assert_eq!(made.made(), 1, "made when over");
        assert_eq!(back.window(0, back.len()), (0..100u8).collect::<Vec<_>>());
        let data: Vec<u8> = (0..HELD + 5).map(|i| i as u8).collect();
        let mut out = SpillOut::lazy(made.clone());
        data[..HELD - 1].iter().for_each(|&b| out.push(b));
        assert_eq!(made.made(), 1);
        out.push(data[HELD - 1]);
        assert_eq!(made.made(), 2, "made at HELD bytes");
        data[HELD..].iter().for_each(|&b| out.push(b));
        let back = out.finish((4096, 1 << 20)).unwrap();
        assert_eq!(back.window(0, back.len()), &data[..]);
    }
}
