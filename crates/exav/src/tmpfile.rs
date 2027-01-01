//! The daemon's spill file, and the test suite's temporary directory.
//!
//! How a file is made and who can read it is [`exav_core::unpack::tmpfile`].
//! What is added here: the handle reads back what it wrote, and refuses to
//! write after that.

// The binary uses the spill file; the integration tests that include this module
// by path use only the directory. Neither has to use all of it.
#![allow(dead_code)]

use exav_core::unpack::tmpfile::{Name, new_dir, scratch_file};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// A temporary file that is gone when dropped, with no name before that on
/// Unix.
///
/// Write it, then read it back through [`TempFile::reopen`], in that order, and
/// not interleaved. [`TempFile::reopen`] says why, and enforces it.
pub struct TempFile {
    file: File,
    /// Set by the first [`TempFile::reopen`]; refuses every write after it.
    read_back: AtomicBool,
    /// After `file`, so that it is closed before it is removed.
    name: Option<Name>,
}

impl TempFile {
    /// Create a new temp file in the system temp directory.
    pub fn new() -> io::Result<TempFile> {
        Self::new_in(&std::env::temp_dir())
    }

    /// Create a new temp file in `dir`.
    ///
    /// Separate from [`TempFile::new`] so a deployment can put spilled payloads
    /// somewhere it chose: a disk with room, a filesystem it is willing to see
    /// fill up, or one that is not shared with everything else on the host.
    pub fn new_in(dir: &Path) -> io::Result<TempFile> {
        let (file, name) = scratch_file(dir)?;
        Ok(TempFile {
            file,
            read_back: AtomicBool::new(false),
            name,
        })
    }

    /// The open handle, for writing the payload in.
    ///
    /// Fallible for the reason in [`TempFile::reopen`]: a reader shares this
    /// handle's offset and rewound it, so a write issued after a read-back
    /// would land at byte 0. Handing out a `&mut File` that could do that is
    /// the one thing this type has to prevent, since the corruption is silent.
    pub fn as_file_mut(&mut self) -> io::Result<&mut File> {
        if self.read_back.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "a temp file cannot be written after it has been read back",
            ));
        }
        Ok(&mut self.file)
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    /// A handle positioned at the start, for reading the payload back.
    ///
    /// There may be no name to open, so this duplicates the descriptor. A
    /// duplicate shares the file **offset**, which is why the rewind happens
    /// here rather than in the caller, and why writing after a read-back is
    /// refused rather than documented. Left to a convention it would fail
    /// silently and expensively: the write would land at byte 0, overwriting
    /// the payload with a fragment of itself, and the scan would then run over
    /// bytes no client ever sent.
    pub fn reopen(&self) -> io::Result<File> {
        use std::io::Seek;
        self.read_back.store(true, Ordering::Release);
        let mut f = self.file.try_clone()?;
        f.seek(io::SeekFrom::Start(0))?;
        Ok(f)
    }
}

impl io::Write for TempFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // See `reopen`: a reader shares this handle's offset and rewound it, so
        // this write would land at byte 0 rather than at the end.
        if self.read_back.load(Ordering::Acquire) {
            return Err(io::Error::other(
                "a temp file cannot be written after it has been read back",
            ));
        }
        self.file.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// A temporary directory that removes itself, and its contents, when dropped.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new() -> io::Result<TempDir> {
        new_dir(&std::env::temp_dir()).map(|path| TempDir { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// On Unix the file has no name once it is made: it stays usable through
    /// the open handle and there is nothing left behind.
    ///
    /// This is what makes a killed worker cost nothing. A spilled payload can be
    /// gigabytes, and a worker that hits its per-job alarm leaves through
    /// `_exit` while one that hits `RLIMIT_AS` or the OOM killer leaves through
    /// `SIGKILL`: neither runs `Drop`. Anything relying on a destructor would
    /// accumulate those payloads in the temp filesystem, and a client can ask
    /// for that as often as it likes.
    #[test]
    fn the_file_round_trips_and_leaves_nothing() {
        let dir = TempDir::new().unwrap();
        let files = || std::fs::read_dir(dir.path()).unwrap().count();
        let mut t = TempFile::new_in(dir.path()).unwrap();
        #[cfg(unix)]
        assert_eq!(files(), 0, "no name while it is open");
        t.as_file_mut().unwrap().write_all(b"payload").unwrap();
        let mut back = String::new();
        t.reopen().unwrap().read_to_string(&mut back).unwrap();
        assert_eq!(back, "payload", "a second handle reads what was written");
        drop(t);
        assert_eq!(files(), 0);
    }

    /// A reader holds a duplicate of the write handle and rewound the shared
    /// offset, so a write after it would land at byte 0 and eat the payload.
    /// Refused loudly, through both ways of reaching the handle: silent
    /// corruption of a spilled object means scanning bytes no client sent.
    #[test]
    fn writing_after_a_read_back_is_refused() {
        let mut t = TempFile::new().unwrap();
        t.as_file_mut().unwrap().write_all(b"payload").unwrap();
        let mut back = String::new();
        t.reopen().unwrap().read_to_string(&mut back).unwrap();
        assert_eq!(back, "payload");

        assert!(t.as_file_mut().is_err(), "the accessor must refuse");
        assert!(t.write(b"more").is_err(), "and so must the Write impl");

        // And the payload is intact, which is the property the refusal buys.
        let mut again = String::new();
        t.reopen().unwrap().read_to_string(&mut again).unwrap();
        assert_eq!(again, "payload");
    }

    #[test]
    fn a_temp_dir_takes_its_contents_with_it() {
        let path;
        {
            let d = TempDir::new().unwrap();
            path = d.path().to_path_buf();
            std::fs::write(path.join("inside"), b"x").unwrap();
        }
        assert!(!path.exists(), "dropping removes the tree");
    }
}
