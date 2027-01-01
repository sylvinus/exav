//! The partitions and filesystems of a disk, walked where they lie.
//!
//! A disk image is a `Read + Seek`; the filesystem readers (NTFS, FAT, and ext
//! for the one volume it holds) take one, so a file comes out of a disk
//! without the disk, or the volume around it, being held.
//!
//! A volume of at most the buffer limit is handed over whole, as a stream, as
//! a partition of a raw disk always was: its raw bytes are scanned and typed
//! one level down, which also reaches whatever it holds that is not a
//! filesystem exav reads. A larger one that is a filesystem exav reads is
//! walked in place. A larger one that is not is streamed when the disk is a
//! file ([`Mode::Raw`]), where those bytes are the input, and reported when
//! the disk is a virtual one ([`Mode::Virtual`]), where its size is only what
//! a header declares and reading it could be a long walk through zeros.

// Every sum and product on a header's number is checked or saturating here; a
// plain one fails the build, so the next edit cannot add the unchecked kind.
#![deny(clippy::arithmetic_side_effects)]
// Each build has the filesystems and the partition walker its features give it.
#![allow(dead_code, unused_imports, unused_variables)]

use std::collections::VecDeque;
use std::io::{self, Read, Seek, SeekFrom};

use super::vol::{Disk, Emit, Found};
use crate::stream::{MemberMeta, Region, Visit, emit_entry, emit_stream_with_holes};
use crate::{Budget, Entry, LimitHit};

/// A member that is only a report: `reason` about `size` bytes of `name`.
pub(crate) fn report(
    name: &str,
    size: u64,
    reason: &'static str,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    report_enc(name, size, false, reason, budget, visit)
}

/// [`report`] of content that is encrypted.
pub(crate) fn report_enc(
    name: &str,
    size: u64,
    encrypted: bool,
    reason: &'static str,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    budget.count_entry()?;
    emit_entry(
        Entry::unsupported(name.to_string(), size, encrypted, reason),
        budget,
        visit,
    )
}

/// What is read to tell a filesystem apart.
const HEAD: usize = 4096;

/// How far into a virtual disk the bytes before the first partition are
/// scanned: the boot code, where a bootkit lives.
const BOOT_AREA: u64 = 1024 * 1024;

/// What the disk is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Mode {
    /// A file's bytes: the disk was scanned as the object it is.
    Raw,
    /// A virtual disk's declared bytes.
    Virtual,
}

/// A filesystem that is read in place.
#[derive(Clone, Copy)]
enum Fs {
    #[cfg(feature = "ntfs")]
    Ntfs,
    #[cfg(feature = "fat")]
    Fat,
    #[cfg(feature = "ext")]
    Ext,
    #[cfg(feature = "exfat")]
    Exfat,
    #[cfg(feature = "squashfs")]
    Squashfs,
    #[cfg(feature = "cramfs")]
    Cramfs,
    #[cfg(feature = "romfs")]
    Romfs,
    #[cfg(feature = "erofs")]
    Erofs,
    #[cfg(feature = "dmg")]
    Hfs,
    #[cfg(feature = "dmg")]
    Apfs,
}

/// The filesystem a volume starting with `head` is. The order is `detect`'s.
fn sniff(head: &[u8]) -> Option<Fs> {
    #[cfg(feature = "dmg")]
    if super::apfs::is_apfs(head) {
        return Some(Fs::Apfs);
    }
    #[cfg(feature = "dmg")]
    if super::hfsplus::is_hfsplus(head) {
        return Some(Fs::Hfs);
    }
    #[cfg(feature = "ext")]
    if super::ext::is_ext(head) {
        return Some(Fs::Ext);
    }
    #[cfg(feature = "fat")]
    if super::fat::is_fat(head) {
        return Some(Fs::Fat);
    }
    #[cfg(feature = "exfat")]
    if super::exfat::is_exfat(head) {
        return Some(Fs::Exfat);
    }
    #[cfg(feature = "squashfs")]
    if super::squashfs::is_squashfs(head) {
        return Some(Fs::Squashfs);
    }
    #[cfg(feature = "cramfs")]
    if super::cramfs::is_cramfs(head) {
        return Some(Fs::Cramfs);
    }
    #[cfg(feature = "romfs")]
    if super::romfs::is_romfs(head) {
        return Some(Fs::Romfs);
    }
    #[cfg(feature = "erofs")]
    if super::erofs::is_erofs(head) {
        return Some(Fs::Erofs);
    }
    #[cfg(feature = "ntfs")]
    if super::sniff::is(head, crate::Format::Ntfs) {
        return Some(Fs::Ntfs);
    }
    let _ = head;
    None
}

/// `[start, start + len)` of a disk, as a disk of its own.
pub(crate) struct Window<'a> {
    disk: &'a mut dyn Disk,
    start: u64,
    len: u64,
    pos: u64,
}

impl<'a> Window<'a> {
    pub(crate) fn new(disk: &'a mut dyn Disk, start: u64, len: u64) -> Self {
        Window {
            disk,
            start,
            len,
            pos: 0,
        }
    }
}

impl Read for Window<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.len.saturating_sub(self.pos);
        let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        if want == 0 {
            return Ok(0);
        }
        let at = self
            .start
            .checked_add(self.pos)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "offset overflow"))?;
        self.disk.seek(SeekFrom::Start(at))?;
        let n = self.disk.read(&mut buf[..want])?;
        self.pos = self.pos.saturating_add(n as u64);
        Ok(n)
    }
}

impl Seek for Window<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(p) => Some(p),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek outside the volume"))?;
        self.pos = pos;
        Ok(pos)
    }
}

/// Run a filesystem walker, which hands each file to an [`Emit`], as a walk
/// handing members to `visit`, each name under `prefix`. A file read as it
/// goes is a streamed member.
pub(crate) fn entries(
    budget: &mut Budget,
    visit: Visit<()>,
    prefix: &str,
    run: &mut dyn FnMut(&mut Budget, Emit) -> crate::Extracted,
) -> Result<Option<()>, LimitHit> {
    let under = |e: Entry| {
        if prefix.is_empty() {
            e
        } else {
            Entry {
                name: format!("{prefix}/{}", e.name),
                ..e
            }
        }
    };
    let mut emit = |found: Found<'_>, budget: &mut Budget| -> Option<crate::Stop> {
        match found {
            Found::Held(e) => emit_entry(under(e), budget, &mut *visit).transpose(),
            Found::Read(e, reader, holes) => {
                let e = under(e);
                let meta = MemberMeta {
                    name: e.name,
                    comp_size: e.comp_size,
                    size: Some(e.comp_size),
                    mtime: e.mtime,
                    mode: e.mode,
                    ..MemberMeta::default()
                };
                emit_stream_with_holes(&meta, reader, Some(&holes), budget, &mut *visit).transpose()
            }
        }
    };
    run(budget, &mut emit)?.transpose()
}

/// A filesystem walker over a volume of a given length.
pub(crate) type VolumeWalker = fn(&mut dyn Disk, u64, &mut Budget, Emit) -> crate::Extracted;

/// Walk a filesystem given whole as a source, with its `walker`.
pub(crate) fn walk_source(
    src: &dyn crate::source::ByteSource,
    budget: &mut Budget,
    visit: Visit<()>,
    walker: VolumeWalker,
) -> Result<Option<()>, LimitHit> {
    entries(budget, visit, "", &mut |budget, sink| {
        walker(
            &mut crate::source::Reader::new(src),
            src.len() as u64,
            budget,
            sink,
        )
    })
}

/// Walk the filesystem `fs` that fills `[start, start + len)` of `disk`, each
/// file's name under `prefix`.
fn walk_fs(
    fs: Fs,
    disk: &mut dyn Disk,
    start: u64,
    len: u64,
    prefix: &str,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    // Borrowed mutably by the filesystem arms; with none compiled in, by none.
    #[allow(unused_mut)]
    let mut window = Window::new(disk, start, len);
    entries(budget, visit, prefix, &mut |budget, sink| match fs {
        #[cfg(feature = "ntfs")]
        Fs::Ntfs => super::ntfs::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "fat")]
        Fs::Fat => super::fat::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "ext")]
        Fs::Ext => super::ext::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "exfat")]
        Fs::Exfat => super::exfat::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "squashfs")]
        Fs::Squashfs => super::squashfs::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "cramfs")]
        Fs::Cramfs => super::cramfs::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "romfs")]
        Fs::Romfs => super::romfs::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "erofs")]
        Fs::Erofs => super::erofs::walk_volume(&mut window, len, budget, sink),
        #[cfg(feature = "dmg")]
        Fs::Hfs => super::hfsplus::walk_volume(&mut window, budget, sink),
        #[cfg(feature = "dmg")]
        Fs::Apfs => super::apfs::walk_volume(&mut window, budget, sink),
    })
}

/// Walk a disk image: the filesystem that starts it, or the volumes its
/// partition table lists. A disk that is neither is reported: its bytes were
/// not read.
pub(crate) fn walk_disk(
    disk: &mut dyn Disk,
    mode: Mode,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let len = disk
        .seek(SeekFrom::End(0))
        .map_err(|e| LimitHit::corrupt(format!("disk: {e}")))?;
    let head = crate::read_at(disk, 0, HEAD)?;
    if let Some(fs) = sniff(&head) {
        return walk_fs(fs, disk, 0, len, "", budget, visit);
    }
    #[cfg(feature = "partition")]
    {
        let regions = super::partition::stream_offsets(disk, budget.limits())?;
        if !regions.is_empty() {
            return walk_regions(disk, regions, mode, budget, visit);
        }
        // A table with nothing in it holds nothing.
        if super::partition::is_table(&head, len) {
            return Ok(None);
        }
    }
    let why = "the disk is larger than the buffer limit and is neither a filesystem nor a \
               partition table exav reads, so its bytes were not examined";
    report("<disk>", len, why, budget, visit)
}

/// Walk the volumes of a partitioned disk.
pub(crate) fn walk_regions(
    disk: &mut dyn Disk,
    regions: Vec<Region>,
    mode: Mode,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let cap = budget.limits().max_buffer_bytes;
    if mode == Mode::Virtual
        && let Some(t) = boot_area(disk, 0, "", &regions, budget, &mut *visit)?
    {
        return Ok(Some(t));
    }
    // A partition table inside a volume puts its partitions at the front, so
    // they are walked in the order the tables list them.
    let mut work: VecDeque<Region> = regions.into();
    while let Some(region) = work.pop_front() {
        let (name, off, len) = match region {
            Region::Member(name, off, len) => (name, off, len),
            // A part of the table that was not walked arrives as it always did.
            Region::Unwalked(..) | Region::Elsewhere(_) => {
                if let Some(t) =
                    crate::stream::stream_stored(disk, budget, &mut *visit, vec![region])?
                {
                    return Ok(Some(t));
                }
                continue;
            }
        };
        let found = if len > cap {
            let head = crate::read_at(&mut Window::new(disk, off, len), 0, HEAD)?;
            match sniff(&head) {
                Some(fs) => walk_fs(fs, disk, off, len, &name, budget, &mut *visit)?,
                None => {
                    if let Some(inner) = nested_table(disk, &name, off, len, budget)? {
                        if mode == Mode::Virtual
                            && let Some(t) =
                                boot_area(disk, off, &name, &inner, budget, &mut *visit)?
                        {
                            return Ok(Some(t));
                        }
                        for r in inner.into_iter().rev() {
                            work.push_front(r);
                        }
                        continue;
                    }
                    if mode == Mode::Raw {
                        stream_volume(disk, name, off, len, budget, visit)?
                    } else {
                        let why = "a volume larger than the buffer limit that is not a \
                                   filesystem exav reads in place, so its bytes were not \
                                   examined";
                        report(&name, len, why, budget, &mut *visit)?
                    }
                }
            }
        } else {
            stream_volume(disk, name, off, len, budget, &mut *visit)?
        };
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

/// The bytes of the volume starting at `base` that come before its first
/// partition, as a member `<boot-area>` under `prefix`.
fn boot_area(
    disk: &mut dyn Disk,
    base: u64,
    prefix: &str,
    regions: &[Region],
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    let first = regions
        .iter()
        .filter_map(|r| match r {
            Region::Member(_, off, _) => Some(off.saturating_sub(base)),
            Region::Unwalked(..) | Region::Elsewhere(_) => None,
        })
        .min();
    let cap = budget.limits().max_buffer_bytes;
    let n = first.map_or(0, |f| f.min(BOOT_AREA).min(cap));
    let Some(n) = usize::try_from(n).ok().filter(|&n| n > 0) else {
        return Ok(None);
    };
    let boot = crate::read_at(&mut Window::new(disk, base, u64::MAX), 0, n)?;
    budget.count_entry()?;
    let name = if prefix.is_empty() {
        "<boot-area>".to_string()
    } else {
        format!("{prefix}/<boot-area>")
    };
    emit_entry(Entry::new(name, boot), budget, visit)
}

/// The partitions of the table that starts the volume `[off, off + len)` of
/// `disk`, at their places in `disk` and named under `name`. A volume with no
/// table, or one with nothing in it, gives `None`.
fn nested_table(
    disk: &mut dyn Disk,
    name: &str,
    off: u64,
    len: u64,
    budget: &mut Budget,
) -> Result<Option<Vec<Region>>, LimitHit> {
    #[cfg(not(feature = "partition"))]
    {
        Ok(None)
    }
    #[cfg(feature = "partition")]
    {
        let found = super::partition::stream_offsets(
            &mut Window::new(&mut *disk, off, len),
            budget.limits(),
        );
        // A table that does not parse leaves the volume as it was.
        let Ok(regions) = found else {
            return Ok(None);
        };
        if regions.is_empty() {
            return Ok(None);
        }
        budget.count_entry()?;
        Ok(Some(
            regions
                .into_iter()
                .map(|r| match r {
                    Region::Member(n, o, l) => {
                        Region::Member(format!("{name}/{n}"), off.saturating_add(o), l)
                    }
                    Region::Unwalked(n, why) => Region::Unwalked(format!("{name}/{n}"), why),
                    Region::Elsewhere(n) => Region::Elsewhere(format!("{name}/{n}")),
                })
                .collect(),
        ))
    }
}

/// Hand the visitor the bytes of a volume as a stream.
fn stream_volume(
    disk: &mut dyn Disk,
    name: String,
    off: u64,
    len: u64,
    budget: &mut Budget,
    visit: Visit<()>,
) -> Result<Option<()>, LimitHit> {
    crate::stream::stream_stored(disk, budget, visit, vec![Region::Member(name, off, len)])
}
