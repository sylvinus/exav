//! Temporary files and directories, made in one place.
//!
//! A scratch file holds somebody's bytes and is read back through the handle
//! it was made with. On Linux, where the filesystem has `O_TMPFILE`, it never
//! has a name. Elsewhere it is made with `create_new` (so a link planted at
//! the name is not followed) under a name that cannot be guessed, and on Unix
//! unlinked at once. On Unix a file is mode 0600 and a directory 0700.

use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The name of a file that has one, removed when this is dropped.
#[derive(Debug)]
pub struct Name(PathBuf);

impl Name {
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Name {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A new file in `dir`, open for reading and writing. The name is given only
/// where one has to stay until the file is closed (not on Unix): drop it after
/// the file.
pub fn scratch_file(dir: &Path) -> io::Result<(File, Option<Name>)> {
    #[cfg(target_os = "linux")]
    if let Some(file) = nameless(dir) {
        return Ok((file, None));
    }
    let (file, name) = named_file(dir)?;
    #[cfg(unix)]
    {
        drop(name);
        Ok((file, None))
    }
    #[cfg(not(unix))]
    Ok((file, Some(name)))
}

/// A new file in `dir` that keeps its name, for a caller that opens it by
/// path.
pub fn named_file(dir: &Path) -> io::Result<(File, Name)> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let (file, path) = under_a_new_name(dir, |path| opts.open(path))?;
    Ok((file, Name(path)))
}

/// A new, empty directory under `parent`. The caller removes it.
pub fn new_dir(parent: &Path) -> io::Result<PathBuf> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    under_a_new_name(parent, |path| builder.create(path)).map(|((), path)| path)
}

/// Run `make`, which must fail on a path that exists, on new names in `dir`
/// until one is free.
fn under_a_new_name<T>(
    dir: &Path,
    make: impl Fn(&Path) -> io::Result<T>,
) -> io::Result<(T, PathBuf)> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut last = io::Error::other("could not create a temporary file");
    for _ in 0..16 {
        // The OS seeds `RandomState`, so the hash cannot be guessed.
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        let path = dir.join(format!("exav-{:x}-{:x}", std::process::id(), h.finish()));
        match make(&path) {
            Ok(made) => return Ok((made, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(last)
}

/// A file that has no name and can be given none, or `None` where the kernel
/// or the filesystem of `dir` does not make one.
#[cfg(target_os = "linux")]
fn nameless(dir: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    // `__O_TMPFILE | O_DIRECTORY` of the kernel's headers, written out so that
    // this crate needs no `libc`. A wrong value is refused by the kernel.
    const O_TMPFILE: Option<i32> = if cfg!(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x",
    )) {
        Some(0o20_200_000)
    } else if cfg!(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )) {
        Some(0o20_040_000)
    } else {
        None
    };
    // With `O_TMPFILE`, this forbids linking the file into the tree later.
    const O_EXCL: i32 = 0o200;
    OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(O_TMPFILE? | O_EXCL)
        .open(dir)
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};

    /// A directory of the test's own, removed with its guard.
    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Dir {
            Dir(new_dir(&std::env::temp_dir()).unwrap())
        }

        fn files(&self) -> usize {
            std::fs::read_dir(&self.0).unwrap().count()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a temporary directory")]
    fn a_scratch_file_reads_back_and_leaves_nothing() {
        let dir = Dir::new();
        let (mut file, name) = scratch_file(&dir.0).unwrap();
        file.write_all(b"payload").unwrap();
        file.rewind().unwrap();
        let mut back = String::new();
        file.read_to_string(&mut back).unwrap();
        assert_eq!(back, "payload");
        #[cfg(unix)]
        assert_eq!(dir.files(), 0, "no name while it is open");
        drop(file);
        drop(name);
        assert_eq!(dir.files(), 0);
    }

    /// The kernel names a file made with no name by its inode: `#123`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_scratch_file_never_has_a_name_on_linux() {
        use std::os::fd::AsRawFd;
        let dir = Dir::new();
        let (file, _) = scratch_file(&dir.0).unwrap();
        let link = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
        let name = link.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with('#'), "{}", link.display());
    }

    #[test]
    #[cfg_attr(target_family = "wasm", ignore = "needs a temporary directory")]
    fn a_named_file_goes_with_its_name() {
        let dir = Dir::new();
        let (a, a_name) = named_file(&dir.0).unwrap();
        let (_b, b_name) = named_file(&dir.0).unwrap();
        assert_ne!(a_name.path(), b_name.path());
        assert_eq!(dir.files(), 2);
        drop(a);
        drop((a_name, b_name));
        assert_eq!(dir.files(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn nobody_else_reads_them() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Dir::new();
        let mode = |m: std::fs::Metadata| m.permissions().mode() & 0o077;
        assert_eq!(mode(std::fs::metadata(&dir.0).unwrap()), 0);
        let (scratch, _) = scratch_file(&dir.0).unwrap();
        assert_eq!(mode(scratch.metadata().unwrap()), 0);
        let (named, _name) = named_file(&dir.0).unwrap();
        assert_eq!(mode(named.metadata().unwrap()), 0);
    }
}
