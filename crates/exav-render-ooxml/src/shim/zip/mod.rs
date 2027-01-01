//! The part of the `zip` crate's API the copied code calls, over exav-unpack's
//! package reader (`exav_unpack::package`). Reading only: [`ZipWriter`] refuses
//! everything, so upstream's saving paths end in an error.
//!
//! Where it differs from the `zip` crate:
//! - only Stored and Deflated parts are read;
//! - a part is read whole at the first `read`, up to its declared size: one that
//!   holds more is an error, as is one past opc's inflated-size limit;
//! - `header_start` and `extra_data_fields` tell nothing: only saving asks.

#![allow(dead_code)]

use std::borrow::Cow;
use std::io::{self, Read, Seek, Write};
use std::marker::PhantomData;
use std::sync::Arc;

use exav_unpack::package::PackageDirectory;

use crate::ooxml_opc::MAX_TOTAL_UNCOMPRESSED_BYTES;

#[derive(Debug, Clone)]
pub struct ZipError(String);

impl std::fmt::Display for ZipError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ZipError {}

impl From<ZipError> for io::Error {
    fn from(e: ZipError) -> Self {
        io::Error::other(e)
    }
}

pub type ZipResult<T> = Result<T, ZipError>;

/// An archive: a name used twice keeps its first place and the last entry's
/// data, as in the `zip` crate. The directory is read once, at
/// [`ZipArchive::new`].
#[derive(Clone)]
pub struct ZipArchive<R> {
    reader: R,
    dir: Arc<PackageDirectory>,
}

impl<R: Read + Seek> ZipArchive<R> {
    pub fn new(mut reader: R) -> ZipResult<Self> {
        let dir = PackageDirectory::open(&mut reader).map_err(|e| ZipError(e.to_string()))?;
        Ok(Self {
            reader,
            dir: Arc::new(dir),
        })
    }

    pub fn len(&self) -> usize {
        self.dir.len()
    }

    pub fn is_empty(&self) -> bool {
        self.dir.is_empty()
    }

    pub fn index_for_name(&self, name: &str) -> Option<usize> {
        (0..self.len()).find(|&i| self.dir.name(i).is_some_and(|n| n == name))
    }

    /// Fails only for an index past the end: what is wrong with a part is the
    /// error of reading it.
    pub fn by_index(&mut self, index: usize) -> ZipResult<read::ZipFile<'_, R>> {
        if index >= self.len() {
            return Err(ZipError(format!("no entry {index}")));
        }
        Ok(read::ZipFile {
            reader: &mut self.reader,
            dir: &self.dir,
            index,
            content: None,
        })
    }

    /// The same: nothing is inflated until the part is read.
    pub fn by_index_raw(&mut self, index: usize) -> ZipResult<read::ZipFile<'_, R>> {
        self.by_index(index)
    }
}

pub mod read {
    use super::*;

    pub struct ZipFile<'a, R> {
        pub(super) reader: &'a mut R,
        pub(super) dir: &'a PackageDirectory,
        pub(super) index: usize,
        pub(super) content: Option<io::Cursor<Vec<u8>>>,
    }

    impl<R> ZipFile<'_, R> {
        pub fn name(&self) -> ZipResult<Cow<'_, str>> {
            self.dir
                .name(self.index)
                .ok_or_else(|| ZipError(format!("no entry {}", self.index)))
        }

        /// The declared inflated size.
        pub fn size(&self) -> u64 {
            self.dir.size(self.index).unwrap_or(0)
        }

        pub fn is_dir(&self) -> bool {
            matches!(self.dir.name_bytes(self.index), Some([.., b'/' | b'\\']))
        }

        pub fn header_start(&self) -> u64 {
            u64::MAX
        }

        pub fn extra_data_fields(&self) -> std::iter::Empty<&ExtraField> {
            std::iter::empty()
        }
    }

    impl<R: Read + Seek> Read for ZipFile<'_, R> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.content.is_none() {
                let max = self.size().min(MAX_TOTAL_UNCOMPRESSED_BYTES);
                let bytes = self
                    .dir
                    .read(&mut *self.reader, self.index, max)
                    .map_err(io::Error::other)?
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "unreadable package part")
                    })?;
                self.content = Some(io::Cursor::new(bytes));
            }
            match &mut self.content {
                Some(content) => content.read(buf),
                None => Ok(0),
            }
        }
    }
}

pub enum ExtraField {
    UnicodePath(()),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionMethod {
    Deflated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum System {
    Unix,
}

pub mod write {
    use super::{CompressionMethod, System};

    #[derive(Debug, Clone, Copy, Default)]
    pub struct SimpleFileOptions {}

    impl SimpleFileOptions {
        pub fn compression_method(self, _: CompressionMethod) -> Self {
            self
        }

        pub fn system(self, _: System) -> Self {
            self
        }
    }
}

fn no_writing() -> ZipError {
    ZipError("writing packages is not supported".into())
}

pub struct ZipWriter<W>(PhantomData<W>);

impl<W> ZipWriter<W> {
    pub fn new(_: W) -> Self {
        Self(PhantomData)
    }

    pub fn start_file(&mut self, _: &str, _: write::SimpleFileOptions) -> ZipResult<()> {
        Err(no_writing())
    }

    pub fn raw_copy_file_rename<R>(&mut self, _: read::ZipFile<'_, R>, _: &str) -> ZipResult<()> {
        Err(no_writing())
    }

    pub fn finish(self) -> ZipResult<W> {
        Err(no_writing())
    }
}

impl<W> Write for ZipWriter<W> {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(no_writing().into())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use exav_unpack::zip_write::{self, FileOptions, Method};

    use super::*;

    fn package(parts: &[(&str, &[u8])], method: Method) -> Vec<u8> {
        let mut zip = zip_write::ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in parts {
            zip.start_file(name, FileOptions::default().method(method))
                .unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn read(archive: &mut ZipArchive<Cursor<&[u8]>>, index: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        archive.by_index(index)?.read_to_end(&mut out)?;
        Ok(out)
    }

    #[test]
    fn parts_are_listed_and_read() {
        let bytes = package(&[("d/", b""), ("a.xml", b"<a/>")], Method::Deflated);
        let mut zip = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
        assert_eq!(zip.len(), 2);
        assert_eq!(zip.index_for_name("a.xml"), Some(1));
        assert!(zip.by_index_raw(0).unwrap().is_dir());
        let file = zip.by_index(1).unwrap();
        assert_eq!(file.name().unwrap(), "a.xml");
        assert_eq!(file.size(), 4);
        assert!(!file.is_dir());
        drop(file);
        assert_eq!(read(&mut zip, 1).unwrap(), b"<a/>");
        assert!(zip.by_index(2).is_err());
    }

    #[test]
    fn a_name_used_twice_gives_the_last_entry() {
        let mut bytes = package(&[("a", b"first"), ("b", b"second")], Method::Stored);
        // The writer refuses a name used twice: rename the second in place.
        for signature in [b"PK\x03\x04", b"PK\x01\x02"] {
            let name_at = if signature[2] == 3 { 30 } else { 46 };
            let second = bytes
                .windows(4)
                .enumerate()
                .filter(|(_, w)| w == signature)
                .nth(1)
                .unwrap()
                .0;
            bytes[second + name_at] = b'a';
        }
        let mut zip = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
        assert_eq!(zip.len(), 1);
        assert_eq!(read(&mut zip, 0).unwrap(), b"second");
    }

    #[test]
    fn a_part_that_holds_more_than_it_declares_is_an_error() {
        let mut bytes = package(&[("a", &[7u8; 4096])], Method::Deflated);
        let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        bytes[central + 24..central + 28].copy_from_slice(&16u32.to_le_bytes());
        let mut zip = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
        assert_eq!(zip.by_index(0).unwrap().size(), 16);
        assert!(read(&mut zip, 0).is_err());
    }

    #[test]
    fn a_part_past_the_package_limit_is_not_inflated() {
        let mut bytes = package(&[("a", b"small")], Method::Deflated);
        let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let past = u32::try_from(MAX_TOTAL_UNCOMPRESSED_BYTES + 1).unwrap();
        bytes[central + 24..central + 28].copy_from_slice(&past.to_le_bytes());
        let mut zip = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
        let err = read(&mut zip, 0).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
    }

    /// A wrong checksum, another method, encryption and a name that is not
    /// UTF-8 each spoil their part alone.
    #[test]
    fn a_part_that_cannot_be_read_spoils_no_other() {
        // The field of the central header, and of the local one, to overwrite.
        for (central_at, local_at, value) in [(16, 14, 0x55u8), (10, 8, 12), (8, 6, 1)] {
            let mut bytes = package(&[("bad", b"text"), ("good", b"text")], Method::Stored);
            let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
            bytes[central + central_at] = value;
            bytes[local_at] = value;
            let mut zip = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
            assert!(zip.by_index(0).is_ok(), "field {central_at}");
            assert!(read(&mut zip, 0).is_err(), "field {central_at}");
            assert_eq!(read(&mut zip, 1).unwrap(), b"text");
        }
        let mut bytes = package(&[("Q", b"text")], Method::Stored);
        let central = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        for at in [30, central + 46] {
            bytes[at] = 0x82;
        }
        let mut zip = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
        assert_eq!(zip.by_index(0).unwrap().name().unwrap(), "é");
        assert_eq!(read(&mut zip, 0).unwrap(), b"text");
    }

    #[test]
    fn five_thousand_parts_are_read_by_index() {
        let names: Vec<String> = (0..5000).map(|i| format!("p{i}")).collect();
        let parts: Vec<(&str, &[u8])> = names.iter().map(|n| (n.as_str(), &b"x"[..])).collect();
        let bytes = package(&parts, Method::Stored);
        let mut zip = ZipArchive::new(Cursor::new(&bytes[..])).unwrap();
        // With the directory read again for each part, this takes seconds.
        let start = std::time::Instant::now();
        for i in 0..zip.len() {
            assert_eq!(read(&mut zip, i).unwrap(), b"x");
        }
        assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
    }

    #[test]
    fn writing_is_refused() {
        let mut zip = ZipWriter::new(Cursor::new(Vec::<u8>::new()));
        let options = write::SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .system(System::Unix);
        assert!(zip.start_file("a", options).is_err());
        assert!(zip.write_all(b"x").is_err());
        assert!(zip.finish().is_err());
    }
}
