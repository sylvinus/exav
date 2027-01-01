//! Temporary files and directories for the tests, which build databases and
//! scan targets; how they are made is [`exav_unpack::tmpfile`].

#![allow(dead_code)]

use exav_unpack::tmpfile::{Name, named_file, new_dir};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};

/// A temporary file with a name, that deletes itself when dropped.
pub struct TempFile {
    file: File,
    name: Name,
}

impl TempFile {
    /// Create a new temp file in the system temp directory.
    pub fn new() -> io::Result<TempFile> {
        let (file, name) = named_file(&std::env::temp_dir())?;
        Ok(TempFile { file, name })
    }

    /// The open handle, for writing the payload in.
    pub fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    /// A second handle positioned at the start, for reading the payload back.
    pub fn reopen(&self) -> io::Result<File> {
        File::open(self.name.path())
    }

    pub fn path(&self) -> &Path {
        self.name.path()
    }
}

impl io::Write for TempFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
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

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn a_temp_file_round_trips_and_disappears() {
        let path;
        {
            let mut t = TempFile::new().unwrap();
            path = t.path().to_path_buf();
            t.as_file_mut().write_all(b"payload").unwrap();
            let mut back = String::new();
            t.reopen().unwrap().read_to_string(&mut back).unwrap();
            assert_eq!(back, "payload", "a second handle reads what was written");
            assert!(path.exists());
        }
        assert!(!path.exists(), "dropping removes the file");
    }

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
    fn names_do_not_repeat() {
        let a = TempFile::new().unwrap();
        let b = TempFile::new().unwrap();
        assert_ne!(a.path(), b.path());
    }

    #[cfg(unix)]
    #[test]
    fn the_file_is_not_readable_by_others() {
        use std::os::unix::fs::PermissionsExt;
        let t = TempFile::new().unwrap();
        let mode = t.as_file().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "a scanned payload is not world-readable");
    }

    #[test]
    #[cfg_attr(
        target_family = "wasm",
        ignore = "host filesystem/tempdir unavailable under WASI"
    )]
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
