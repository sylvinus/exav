//! ZIP packages (OpenDocument, OOXML, iWork) read and written within limits.

use std::io::{Cursor, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::error::{Error, Result};
use super::limits::Budget;
use exav_unpack::package::{NotZip, Package, PartError};
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};

/// What a package is read from: its bytes, or a reader that fetches the
/// parts asked for.
pub use exav_unpack::package::ReadSeek as Source;

/// Members' names are listed up to this many.
pub(crate) const MAX_NAMES: usize = 1 << 16;

/// A ZIP package read by exav-unpack's package reader.
pub struct Zip<'a>(Package<'a>);

fn not_zip(e: NotZip) -> Error {
    Error::NotFormat(format!("not a ZIP package: {e}"))
}

impl<'a> Zip<'a> {
    pub fn open(bytes: &'a [u8]) -> Result<Zip<'a>> {
        Package::from_bytes(bytes).map(Zip).map_err(not_zip)
    }

    pub fn from_source(source: Box<dyn Source + 'a>) -> Result<Zip<'a>> {
        Package::from_reader(source).map(Zip).map_err(not_zip)
    }

    /// Member names, at most 65536 of them.
    pub fn names(&self) -> Vec<String> {
        self.0.names(MAX_NAMES)
    }

    /// The member's size when inflated, as its directory entry says.
    pub fn size(&self, name: &str) -> Option<u64> {
        self.0.size(name)
    }

    /// A member, `None` when absent or unreadable; past `max` bytes, an
    /// error. The caller charges the bytes.
    pub fn read(&mut self, name: &str, max: u64) -> Result<Option<Vec<u8>>> {
        self.0.read(name, max).map_err(|e| match e {
            PartError::Encrypted => Error::Encrypted,
            PartError::TooLarge => Error::TooLarge("a package part"),
        })
    }

    /// As [`Zip::read`], the bytes charged to the budget.
    pub(crate) fn get(
        &mut self,
        name: &str,
        max: u64,
        budget: &mut Budget,
    ) -> Result<Option<Vec<u8>>> {
        let part = self.read(name, max)?;
        if let Some(v) = &part {
            budget.alloc(v.len() as u64)?;
        }
        Ok(part)
    }
}

/// A ZIP archive written to memory, refused past `limit` bytes.
pub struct PackageWriter {
    lift: Lift,
    z: Option<ZipWriter<Out>>,
}

/// The output of a ZIP writer, refused past a limit.
pub(crate) struct Out {
    buf: Cursor<Vec<u8>>,
    limit: Arc<AtomicU64>,
}

/// Lifts its [`Out`]'s limit.
pub(crate) struct Lift(Arc<AtomicU64>);

impl Lift {
    /// Lets the writer finish: only its central directory and the last of its
    /// compressed data are left to write, and what was written before is what
    /// the limit was about.
    pub(crate) fn lift(&self) {
        self.0.store(u64::MAX, Ordering::Relaxed);
    }
}

impl Out {
    /// An output of up to `limit` bytes, with room for `capacity` made at
    /// once.
    pub(crate) fn new(capacity: usize, limit: u64) -> (Out, Lift) {
        let limit = Arc::new(AtomicU64::new(limit));
        let out = Out {
            buf: Cursor::new(Vec::with_capacity(capacity)),
            limit: Arc::clone(&limit),
        };
        (out, Lift(limit))
    }

    pub(crate) fn into_inner(self) -> Vec<u8> {
        self.buf.into_inner()
    }
}

impl Write for Out {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.buf.position() + b.len() as u64 > self.limit.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("output too large"));
        }
        self.buf.write(b)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Out {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        self.buf.seek(p)
    }
}

fn werr(e: impl std::fmt::Display) -> Error {
    let s = e.to_string();
    if s.contains("too large") {
        Error::TooLarge("a package part")
    } else {
        Error::Malformed(format!("writing the package: {s}"))
    }
}

impl PackageWriter {
    pub fn new(limit: u64) -> PackageWriter {
        let (out, lift) = Out::new(0, limit);
        PackageWriter {
            lift,
            z: Some(ZipWriter::new(out)),
        }
    }

    /// Adds a member, deflated or stored.
    pub fn put(&mut self, name: &str, data: &[u8], compress: bool) -> Result<()> {
        let method = if compress {
            Method::Deflated
        } else {
            Method::Stored
        };
        let opt = FileOptions::default()
            .method(method)
            .level(compress.then_some(6));
        let Some(z) = self.z.as_mut() else {
            return Err(Error::Malformed(
                "writing the package: the package is finished".to_string(),
            ));
        };
        z.start_file(name, opt).map_err(werr)?;
        z.write_all(data).map_err(werr)
    }

    /// The archive's bytes.
    pub fn finish(mut self) -> Result<Vec<u8>> {
        let Some(z) = self.z.take() else {
            return Err(Error::Malformed(
                "writing the package: the package is finished".to_string(),
            ));
        };
        self.lift.lift();
        let out = z.finish().map_err(werr)?;
        Ok(out.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bounds() {
        let mut w = PackageWriter::new(1 << 20);
        w.put("a.txt", b"hello", true).unwrap();
        w.put("b/c.bin", &[7u8; 5000], false).unwrap();
        let bytes = w.finish().unwrap();
        let mut z = Zip::open(&bytes).unwrap();
        assert_eq!(z.names().len(), 2);
        assert_eq!(z.read("a.txt", 100).unwrap().unwrap(), b"hello");
        assert_eq!(z.read("missing", 100).unwrap(), None);
        assert_eq!(
            z.read("b/c.bin", 100),
            Err(Error::TooLarge("a package part"))
        );
        assert!(matches!(Zip::open(b"nope"), Err(Error::NotFormat(_))));
        // Bit 0 of the general purpose flags marks a member as encrypted.
        let mut e = bytes.clone();
        for i in 0..e.len().saturating_sub(10) {
            if e[i..].starts_with(b"PK\x03\x04") {
                e[i + 6] |= 1;
            } else if e[i..].starts_with(b"PK\x01\x02") {
                e[i + 8] |= 1;
            }
        }
        let mut z = Zip::open(&e).unwrap();
        assert_eq!(z.read("a.txt", 100), Err(Error::Encrypted));
        let mut small = PackageWriter::new(100);
        assert_eq!(
            small.put("x", &[1u8; 5000], false),
            Err(Error::TooLarge("a package part"))
        );
    }

    /// A member marked encrypted is an encrypted document, not a missing
    /// part, whichever way it is read.
    #[test]
    fn an_encrypted_member_read_for_the_budget_is_said_to_be_encrypted() {
        let mut w = PackageWriter::new(1 << 20);
        w.put("content.xml", b"<x/>", true).unwrap();
        let mut bytes = w.finish().unwrap();
        let mut budget = Budget::new(Default::default());
        assert_eq!(
            Zip::open(&bytes)
                .unwrap()
                .get("content.xml", 100, &mut budget)
                .unwrap()
                .unwrap(),
            b"<x/>"
        );
        assert_eq!(budget.used(), 4);
        for i in 0..bytes.len().saturating_sub(10) {
            if bytes[i..].starts_with(b"PK\x03\x04") {
                bytes[i + 6] |= 1;
            } else if bytes[i..].starts_with(b"PK\x01\x02") {
                bytes[i + 8] |= 1;
            }
        }
        assert_eq!(
            Zip::open(&bytes)
                .unwrap()
                .get("content.xml", 100, &mut budget),
            Err(Error::Encrypted)
        );
    }

    /// A part is held in what it takes and a quarter more at most, where
    /// `read_to_end` doubles its buffer to as much again.
    #[test]
    fn a_part_is_held_in_little_more_than_its_length() {
        let mut w = PackageWriter::new(4 << 20);
        let part = vec![7u8; (1 << 20) + 1];
        w.put("p.bin", &part, true).unwrap();
        let bytes = w.finish().unwrap();
        let v = Zip::open(&bytes)
            .unwrap()
            .read("p.bin", 2 << 20)
            .unwrap()
            .unwrap();
        assert_eq!(v.len(), part.len());
        assert!(
            v.capacity() <= part.len() + part.len() / 4,
            "{}",
            v.capacity()
        );
    }
}
