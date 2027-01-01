//! The one ELF reader: the file header, the two header tables, and what the
//! scanner asks of them. Where the image ends (the bytes after it are appended
//! data, as the bytes after a PE's last section are), the offsets a signature
//! is anchored at, whether the headers hold together, and whether the section
//! table was stripped. Records are decoded by the `elf` crate, re-exported as
//! [`records`] for the readers of further tables (YARA's `elf` module).

use std::borrow::Cow;

use ::elf::endian::{AnyEndian, EndianParse};
use ::elf::file::{Class, ELF32_EHDR_TAILSIZE, ELF64_EHDR_TAILSIZE, FileHeader};
use ::elf::parse::ParseAt;
use ::elf::section::SectionHeader;
use ::elf::segment::ProgramHeader;
use exav_pe_emu::pe::Window;

/// The `elf` crate, whose records every reader of an ELF decodes with.
pub use ::elf as records;

/// What a signature is anchored at in an ELF: see [`layout`].
#[derive(Debug, Default)]
pub struct Layout {
    /// File offset of the entry point.
    pub entry: Option<u64>,
    /// File offset of each section header, counted from the null section.
    pub section_rawptrs: Vec<u64>,
    /// Size in the file of each section, 0 for one with no bytes (`SHT_NOBITS`).
    pub section_rawsizes: Vec<u64>,
}

/// Header fields and table entries read through one cached window, so a walk
/// over many small records does not cost a read of the object per record.
struct Cached<'a, 'w> {
    window: &'a Window<'w>,
    len: usize,
    at: usize,
    buf: Cow<'w, [u8]>,
}

impl<'a, 'w> Cached<'a, 'w> {
    fn new(window: &'a Window<'w>, len: usize) -> Self {
        Cached {
            window,
            len,
            at: 0,
            buf: Cow::Borrowed(&[]),
        }
    }

    /// `len` bytes at `off`, or `None` when the object ends first.
    fn get(&mut self, off: u64, len: usize) -> Option<&[u8]> {
        let off = usize::try_from(off).ok()?;
        let end = off.checked_add(len)?;
        if end > self.len {
            return None;
        }
        if off < self.at || end > self.at + self.buf.len() {
            self.at = off;
            self.buf = (self.window)(off, len.max(64 * 1024));
        }
        self.buf.get(off - self.at..end - self.at)
    }

    /// The `size` bytes of a table entry at `at` that the object has, padded
    /// with zeros, if it has the first `read` of them: what an entry has past
    /// the fields that are read is not looked at.
    fn padded_entry(&mut self, at: u64, read: usize, size: usize) -> Option<[u8; 64]> {
        let left = (self.len as u64).checked_sub(at)?;
        let have = usize::try_from(left).map_or(size, |left| left.min(size));
        if have < read {
            return None;
        }
        let mut entry = [0u8; 64];
        entry[..have].copy_from_slice(self.get(at, have)?);
        Some(entry)
    }

    /// The file header. `None` when the object is not an ELF or ends in it.
    fn header(&mut self, strict: bool) -> Option<FileHeader<AnyEndian>> {
        let class = *self.get(0, 16)?.get(4)?;
        let head = self.get(0, if class == 2 { 64 } else { 52 })?;
        file_header(head, strict)
    }

    /// The program header at `at`, of which the first `read` bytes are needed.
    fn program_header(
        &mut self,
        header: &FileHeader<AnyEndian>,
        at: u64,
        read: usize,
    ) -> Option<ProgramHeader> {
        let entry = self.padded_entry(at, read, ProgramHeader::size_for(header.class))?;
        ProgramHeader::parse_at(header.endianness, header.class, &mut 0, &entry).ok()
    }

    /// The section header at `at`, of which the first `read` bytes are needed.
    fn section_header(
        &mut self,
        header: &FileHeader<AnyEndian>,
        at: u64,
        read: usize,
    ) -> Option<SectionHeader> {
        let entry = self.padded_entry(at, read, SectionHeader::size_for(header.class))?;
        SectionHeader::parse_at(header.endianness, header.class, &mut 0, &entry).ok()
    }
}

/// The file header in `head`, the first 52 bytes of an ELF32 or 64 of an ELF64
/// (more are not looked at). The class must be one of the two and the version
/// is not looked at. `strict` refuses a byte order that is neither of the two;
/// otherwise anything but little-endian is big-endian.
pub fn file_header(head: &[u8], strict: bool) -> Option<FileHeader<AnyEndian>> {
    if head.get(..4)? != b"\x7fELF" {
        return None;
    }
    let (class, tail) = match head[4] {
        1 => (Class::ELF32, ELF32_EHDR_TAILSIZE),
        2 => (Class::ELF64, ELF64_EHDR_TAILSIZE),
        _ => return None,
    };
    let endian = if strict {
        AnyEndian::from_ei_data(*head.get(5)?).ok()?
    } else if head.get(5)? == &1 {
        AnyEndian::Little
    } else {
        AnyEndian::Big
    };
    let tail = head.get(16..16usize.checked_add(tail)?)?;
    FileHeader::parse_tail((endian, class, head[7], head[8]), tail).ok()
}

/// The end of the ELF image the window reads, in an object of `len` bytes: the
/// header, the two header tables, and the bytes in the file of every segment
/// and section. A table longer than `limit` is not read, and the end of what
/// was read, past `limit`, is the answer. `None` if the headers do not parse,
/// or a table runs past the object.
pub fn image_end(window: &Window, len: usize, limit: usize) -> Option<usize> {
    let mut c = Cached::new(window, len);
    let header = c.header(true)?;
    let wide = header.class == Class::ELF64;
    let (ph_min, sh_min) = (
        ProgramHeader::size_for(header.class) as u64,
        SectionHeader::size_for(header.class) as u64,
    );
    let len = len as u64;
    let mut end: u64 = if wide { 64 } else { 52 };
    // The bytes of an entry that are read: up to the size of a segment in the
    // file or of a section.
    let (ph_read, sh_read) = if wide { (40, 40) } else { (20, 24) };
    // No section table at offset 0, and with no count the null section's size
    // is the count (what a table of 0xff00 sections or more does).
    let shnum = match header.e_shnum {
        _ if header.e_shoff == 0 => 0,
        0 => c.section_header(&header, header.e_shoff, sh_read)?.sh_size,
        n => u64::from(n),
    };
    for (off, num, entsize, min, sections) in [
        (
            header.e_phoff,
            u64::from(header.e_phnum),
            u64::from(header.e_phentsize),
            ph_min,
            false,
        ),
        (
            header.e_shoff,
            shnum,
            u64::from(header.e_shentsize),
            sh_min,
            true,
        ),
    ] {
        if num == 0 {
            continue;
        }
        if entsize < min {
            return None;
        }
        let table_end = off.checked_add(num.checked_mul(entsize)?)?;
        if table_end > len {
            return None;
        }
        end = end.max(table_end);
        if table_end > limit as u64 {
            return usize::try_from(end).ok();
        }
        for i in 0..num {
            let at = off + i * entsize;
            let (offset, size) = if sections {
                let s = c.section_header(&header, at, sh_read)?;
                // `SHT_NOBITS` has no bytes in the file, whatever its size says.
                if s.sh_type == 8 {
                    continue;
                }
                (s.sh_offset, s.sh_size)
            } else {
                let p = c.program_header(&header, at, ph_read)?;
                (p.p_offset, p.p_filesz)
            };
            end = end.max(offset.saturating_add(size).min(len));
        }
    }
    usize::try_from(end).ok()
}

/// Where the loader of an AppImage looks for its filesystem: the end of the
/// section table or of the last section, the later one. Segments and the other
/// sections are not looked at, whatever they say they hold. `None` if the
/// headers do not parse or there is no section table.
#[cfg_attr(not(feature = "squashfs"), allow(dead_code))]
pub(crate) fn sections_end(window: &Window, len: usize) -> Option<usize> {
    let mut c = Cached::new(window, len);
    let header = c.header(true)?;
    let read = if header.class == Class::ELF64 { 40 } else { 24 };
    let size = u64::from(header.e_shentsize);
    let last = u64::from(header.e_shnum)
        .checked_sub(1)?
        .checked_mul(size)?;
    let last = header.e_shoff.checked_add(last)?;
    let s = c.section_header(&header, last, read)?;
    let end = last
        .checked_add(size)?
        .max(s.sh_offset.saturating_add(s.sh_size));
    usize::try_from(end).ok()
}

/// Where the image of the ELF file `window` reads ends, and up to
/// [`crate::AFTER_IMAGE`] bytes from there, when they run past the first
/// `searched` bytes, which a check has searched already.
#[cfg_attr(not(feature = "sfx"), allow(dead_code))]
pub(crate) fn after_image<'w>(
    window: &Window<'w>,
    len: usize,
    searched: usize,
) -> Option<(usize, Cow<'w, [u8]>)> {
    // A table longer than the start that detection reads is not walked: the
    // image is taken to end where the tables do, or where what was walked does.
    let end = image_end(window, len, crate::DETECT_HEAD)?;
    if end >= len || end.saturating_add(crate::AFTER_IMAGE) <= searched {
        return None;
    }
    Some((end, window(end, crate::AFTER_IMAGE)))
}

/// The [`Layout`] of an ELF file, for the `EP`, `Sn`, `SL` and `SEn` offsets of
/// a `Target:6` signature, read from the headers alone.
///
/// As clamscan resolves them (measured, with one signature per offset and one
/// wrong by three bytes as the control): `EP` is the entry point's file
/// offset, found by the loadable segment whose memory image holds it (the
/// part past the file's bytes, the `.bss`, included), and `Sn` is the file
/// offset of section header `n`, counted from the null section at 0. A section
/// with no bytes in the file (`SHT_NOBITS`) is a point. A byte order that is
/// neither of the two is read as big-endian, as [`is_broken`] does.
pub fn layout(window: &Window, len: usize) -> Option<Layout> {
    let mut c = Cached::new(window, len);
    let header = c.header(false)?;
    let wide = header.class == Class::ELF64;
    let (ph_min, sh_min) = (
        ProgramHeader::size_for(header.class) as u64,
        SectionHeader::size_for(header.class) as u64,
    );
    let entry_va = header.e_entry;
    let (ph_entsize, sh_entsize) = (u64::from(header.e_phentsize), u64::from(header.e_shentsize));

    let mut entry = None;
    if ph_entsize >= ph_min {
        // The type, the offset, the address and the size in memory are read:
        // the entry has to hold them.
        let read = if wide { 48 } else { 24 };
        for i in 0..u64::from(header.e_phnum) {
            let p = header.e_phoff.checked_add(i * ph_entsize)?;
            let Some(segment) = c.program_header(&header, p, read) else {
                break;
            };
            // PT_LOAD
            if segment.p_type == 1
                && entry_va >= segment.p_vaddr
                && entry_va - segment.p_vaddr < segment.p_memsz
            {
                entry = segment.p_offset.checked_add(entry_va - segment.p_vaddr);
                break;
            }
        }
    }

    let mut section_rawptrs = Vec::new();
    let mut section_rawsizes = Vec::new();
    if sh_entsize >= sh_min {
        // The type, the offset and the size are read.
        let read = if wide { 40 } else { 24 };
        for i in 0..u64::from(header.e_shnum) {
            let Some(s) = header.e_shoff.checked_add(i * sh_entsize) else {
                break;
            };
            let Some(section) = c.section_header(&header, s, read) else {
                break;
            };
            section_rawptrs.push(section.sh_offset);
            // SHT_NOBITS
            section_rawsizes.push(if section.sh_type == 8 {
                0
            } else {
                section.sh_size
            });
        }
    }
    Some(Layout {
        entry,
        section_rawptrs,
        section_rawsizes,
    })
}

/// Whether the headers of the ELF file the window reads describe a layout no
/// loader could map: an unknown class, a program header table that is not in
/// the file, the wrong size or too many, an entry point in no segment, or a
/// section header table that is not in the file or has the wrong entry size.
/// A header cut short is too little to judge, and a zero section entry size
/// is a stripped table, which [`section_headers_stripped`] reports.
pub fn is_broken(window: &Window, len: usize) -> bool {
    let mut c = Cached::new(window, len);
    let Some(class) = c.get(0, 16).map(|ident| ident[4]) else {
        return false;
    };
    let wide = match class {
        1 => false,
        2 => true,
        _ => return true,
    };
    let (ph_size, sh_size) = if wide { (56, 64) } else { (32, 40) };
    // Anything but little-endian is read as big-endian.
    let Some(header) = c.header(false) else {
        return false;
    };
    let (ph_entsize, phnum) = (u64::from(header.e_phentsize), u64::from(header.e_phnum));
    let (sh_entsize, shnum) = (u64::from(header.e_shentsize), u64::from(header.e_shnum));
    if phnum > 0 {
        if phnum > 128 || ph_entsize != ph_size {
            return true;
        }
        let Some(table) = c.get(header.e_phoff, (phnum * ph_size) as usize) else {
            return true;
        };
        // Inside some segment's memory image, whatever its type. 0 is no entry.
        let entry = header.e_entry;
        let mapped = table.chunks_exact(ph_size as usize).any(|p| {
            ProgramHeader::parse_at(header.endianness, header.class, &mut 0, p)
                .is_ok_and(|p| entry >= p.p_vaddr && entry - p.p_vaddr < p.p_memsz)
        });
        if entry != 0 && !mapped {
            return true;
        }
    }
    if sh_entsize == 0 {
        return false;
    }
    sh_entsize != sh_size
        || (shnum > 0 && c.get(header.e_shoff, (shnum * sh_size) as usize).is_none())
}

/// Whether the section header table of the ELF file the window reads has been
/// stripped: its entry size is zero, so the table cannot be walked at all.
pub fn section_headers_stripped(window: &Window) -> bool {
    let head = window(0, 64);
    file_header(&head, false).is_some_and(|header| header.e_shentsize == 0)
}

#[cfg(test)]
mod tests {
    use exav_pe_emu::pe::slice_window;

    use super::*;

    /// A little-endian ELF64: header, one `PT_LOAD` at 64 mapping the file
    /// from 0x1000 (entry 0x1078, file offset 120) with 100 bytes of `.bss`
    /// past it, 32 bytes of contents, and the null section, `.text` and a
    /// `SHT_NOBITS` section of 100 bytes at 152.
    fn elf64() -> Vec<u8> {
        let mut e = vec![0u8; 344];
        e[..4].copy_from_slice(b"\x7fELF");
        e[4] = 2;
        e[5] = 1;
        e[6] = 1;
        let put = |e: &mut Vec<u8>, at: usize, v: u64, n: usize| {
            e[at..at + n].copy_from_slice(&v.to_le_bytes()[..n])
        };
        for (at, v, n) in [
            (24, 0x1078, 8),
            (32, 64, 8),
            (40, 152, 8),
            (54, 56, 2),
            (56, 1, 2),
            (58, 64, 2),
            (60, 3, 2),
            // The segment: type, offset, address, sizes in the file and in memory.
            (64, 1, 4),
            (72, 0, 8),
            (80, 0x1000, 8),
            (96, 152, 8),
            (104, 252, 8),
            // `.text` (type 1, offset 120, size 32), `.bss` (type 8, 100 bytes).
            (152 + 64 + 4, 1, 4),
            (152 + 64 + 24, 120, 8),
            (152 + 64 + 32, 32, 8),
            (152 + 128 + 4, 8, 4),
            (152 + 128 + 24, 152, 8),
            (152 + 128 + 32, 100, 8),
        ] {
            put(&mut e, at, v, n);
        }
        e
    }

    fn with(mut e: Vec<u8>, at: usize, v: u64, n: usize) -> Vec<u8> {
        e[at..at + n].copy_from_slice(&v.to_le_bytes()[..n]);
        e
    }

    #[test]
    fn the_header_is_read_in_the_byte_order_asked_for() {
        let e = elf64();
        assert!(file_header(&e, true).is_some_and(|h| h.endianness.is_little()));
        // A byte order that is neither: refused, or read as big-endian.
        let odd = with(e.clone(), 5, 3, 1);
        assert!(file_header(&odd, true).is_none());
        assert!(file_header(&odd, false).is_some_and(|h| h.endianness.is_big()));
        // The class must be one of the two, the version is not looked at.
        assert!(file_header(&with(e.clone(), 4, 3, 1), false).is_none());
        assert!(file_header(&with(e.clone(), 6, 9, 1), true).is_some());
        assert!(file_header(&e[..63], true).is_none());
    }

    #[test]
    fn the_anchors_are_the_entry_and_the_sections_with_bytes() {
        let e = elf64();
        let layout = layout(&|off, len| slice_window(&e, off, len), e.len()).unwrap();
        assert_eq!(layout.entry, Some(120));
        assert_eq!(layout.section_rawptrs, [0, 120, 152]);
        // The section with no bytes in the file is a point.
        assert_eq!(layout.section_rawsizes, [0, 32, 0]);
        assert_eq!(
            image_end(&|off, len| slice_window(&e, off, len), e.len(), 1 << 20),
            Some(344)
        );
    }

    #[test]
    fn headers_that_no_loader_could_map_are_broken_and_a_stripped_table_is_not() {
        let broken = |e: &[u8]| is_broken(&|off, len| slice_window(e, off, len), e.len());
        let stripped = |e: &[u8]| section_headers_stripped(&|off, len| slice_window(e, off, len));
        let e = elf64();
        assert!(!broken(&e) && !stripped(&e));
        // An entry point in no segment, too many segments, a section table
        // past the file, a section entry of the wrong size, an unknown class.
        assert!(broken(&with(e.clone(), 24, 0x5000, 8)));
        // Segments that all fit in the file, with no entry point.
        let mut many = with(e.clone(), 24, 0, 8);
        many.resize(8000, 0);
        assert!(!broken(&with(many.clone(), 56, 128, 2)));
        assert!(broken(&with(many, 56, 129, 2)));
        assert!(broken(&with(e.clone(), 40, 400, 8)));
        assert!(broken(&with(e.clone(), 58, 40, 2)));
        assert!(broken(&with(e.clone(), 4, 3, 1)));
        // A header cut short is too little to judge.
        assert!(!broken(&e[..50]));
        // A zero entry size is a stripped table: reported by its own check.
        let zero = with(e.clone(), 58, 0, 2);
        assert!(!broken(&zero) && stripped(&zero));
    }
}
