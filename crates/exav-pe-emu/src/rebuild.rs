//! The import table of an image the emulator dumped, written again.
//!
//! A stub resolves the imports of the program it unpacks into the address
//! tables, and often leaves nothing that names them: the lookup tables are
//! zero or are the address tables themselves, and what a reader finds in an
//! address table is an address that is no RVA. The dump keeps the addresses the
//! emulator gave out, and each stands for one export of one library. The
//! tables of the dump are found by those addresses, and the directory is
//! written as a new section: a descriptor for each library, with the lookup
//! table and the names that go with it, and the address tables where they are.

use std::collections::HashSet;

use crate::image::PeImage;
use crate::pe::imports::{self, Function};
use crate::pe::{Pe, Reading, RvaMap, field};

/// `NumberOfRvaAndSizes` needs this many entries for the import address table.
const DIRECTORY_IAT: usize = 12;
const DIRECTORY_BOUND_IMPORT: usize = 11;
/// Initialized data, readable and writable.
const DATA_RW: u32 = 0xC000_0040;

fn le32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        d.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn put32(d: &mut [u8], at: usize, v: u32) {
    if let Some(slot) = d.get_mut(at..at + 4) {
        slot.copy_from_slice(&v.to_le_bytes());
    }
}

fn align_up(v: u32, to: u32) -> u32 {
    v.saturating_add(to - 1) & !(to - 1)
}

/// Whether the import table of `image` reads in full: it lists a library, and
/// every entry names an export.
pub(crate) fn reads_whole(image: &[u8]) -> bool {
    let Some(pe) = Pe::parse(image) else {
        return false;
    };
    let Some(dir) = pe
        .directory(field::DIRECTORY_IMPORT)
        .filter(|dir| !dir.is_empty())
    else {
        return false;
    };
    let map = RvaMap::new(&pe, Reading::Clamscan);
    let Ok(read) = imports::read(image, dir, &|rva| map.offset(rva), pe.is_64(), usize::MAX) else {
        return false;
    };
    !read.fault
        && !read.libraries.is_empty()
        && read
            .libraries
            .iter()
            .flat_map(|library| &library.functions)
            .all(|function| !matches!(function, Function::Unread))
}

/// One library of the rebuilt table.
struct Library {
    name: String,
    /// Where its address table is.
    at: u32,
    /// What its slots stand for: a name, or `#` and an ordinal.
    names: Vec<String>,
}

/// The tables the dump's own import directory points to, where it still has
/// one: the address tables count for a single import too.
fn address_tables(image: &[u8], dir: (u32, u32)) -> Vec<u32> {
    let mut tables = Vec::new();
    let (at, size) = (dir.0 as usize, dir.1 as usize);
    for i in 0..size / 20 {
        let Some(first) = at
            .checked_add(i * 20 + 16)
            .and_then(|slot| le32(image, slot))
        else {
            break;
        };
        if first != 0 {
            tables.push(first);
        }
    }
    tables
}

/// The slots of `image`, a PE32 dumped in memory layout, that hold an address
/// `export_at` knows, `in_range` being the addresses there are: `(rva, address)`,
/// in order of rva.
pub(crate) fn bound_slots(
    image: &[u8],
    export_at: &dyn Fn(u32) -> Option<(String, String)>,
    in_range: (u32, u32),
) -> Vec<(u32, u32)> {
    let Some(pe) = PeImage::parse(image) else {
        return Vec::new();
    };
    let mut slots: Vec<(u32, u32)> = Vec::new();
    let mut sections: Vec<_> = pe.sections.iter().collect();
    sections.sort_by_key(|s| s.vaddr);
    // Sections may overlap: where the reading of the ones before ended, for
    // each remainder of the address by 4, so that no slot is read twice.
    let mut read_to = [0usize; 4];
    for s in sections {
        let start = s.vaddr as usize;
        let end = start
            .saturating_add(s.vsize.max(s.raw_size) as usize)
            .min(image.len());
        let done = &mut read_to[start % 4];
        let mut rva = start.max(*done);
        *done = rva.max(end - end.saturating_sub(start) % 4);
        while rva + 4 <= end {
            if let Some(value) = le32(image, rva)
                && value >= in_range.0
                && value < in_range.1
                && export_at(value).is_some()
            {
                slots.push((rva as u32, value));
            }
            rva += 4;
        }
    }
    slots.sort_unstable();
    slots.dedup();
    slots
}

/// Write the import table of `image`, a PE32 dumped in memory layout (each
/// section at its address), from the slots that hold an address `export_at`
/// knows, `in_range` being the addresses there are. Done when the table the
/// image has does not read in full, and when what is made reads; the image
/// grows by one section and no more than `cap` bytes in all. `true` when it was
/// rewritten.
pub(crate) fn imports(
    image: &mut Vec<u8>,
    export_at: &dyn Fn(u32) -> Option<(String, String)>,
    in_range: (u32, u32),
    cap: usize,
) -> bool {
    if reads_whole(image) {
        return false;
    }
    let Some(pe) = PeImage::parse(image) else {
        return false;
    };
    // Memory layout: an RVA is an offset of the dump.
    if pe.sections.iter().any(|s| s.raw_ptr != s.vaddr) {
        return false;
    }
    let sections = pe.sections.len();

    let slots = bound_slots(image, export_at, in_range);

    // Runs of slots, a library for each export of another one.
    let known: HashSet<u32> = address_tables(image, pe.import_dir).into_iter().collect();
    let mut libraries: Vec<Library> = Vec::new();
    // The least the image grows to: a lookup entry and a name for each slot.
    let mut least = image.len();
    let mut run_start = 0;
    while run_start < slots.len() {
        let mut run_end = run_start + 1;
        while run_end < slots.len() && slots[run_end].0 == slots[run_end - 1].0 + 4 {
            run_end += 1;
        }
        let run = &slots[run_start..run_end];
        run_start = run_end;
        if run.len() < 2 && !known.contains(&run[0].0) {
            continue;
        }
        for &(at, value) in run {
            let Some((library, name)) = export_at(value) else {
                continue;
            };
            least = least.saturating_add(4);
            if !name.starts_with('#') {
                least = least.saturating_add(name.len() + 3);
            }
            if least > cap {
                return false;
            }
            match libraries.last_mut() {
                Some(last)
                    if last.name == library && last.at + 4 * last.names.len() as u32 == at =>
                {
                    last.names.push(name);
                }
                _ => libraries.push(Library {
                    name: library,
                    at,
                    names: vec![name],
                }),
            }
        }
    }
    if libraries.is_empty() {
        return false;
    }

    // The new section: descriptors, a lookup table for each, then the names.
    let mut section = vec![0u8; (libraries.len() + 1) * 20];
    let mut lookups = Vec::new();
    for library in &libraries {
        lookups.push(section.len());
        section.resize(section.len() + (library.names.len() + 1) * 4, 0);
    }
    let size_of_image = pe.size_of_image;
    let first = pe
        .sections
        .iter()
        .map(|s| s.vaddr.saturating_add(s.vsize.max(s.raw_size)))
        .max()
        .unwrap_or(0)
        .max(image.len() as u32);
    let new_at = align_up(first, pe.section_align).max(align_up(size_of_image, pe.section_align));
    let mut descriptors = Vec::new();
    for (library, &lookup) in libraries.iter().zip(&lookups) {
        let name_at = section.len();
        section.extend_from_slice(library.name.as_bytes());
        section.push(0);
        if section.len() % 2 == 1 {
            section.push(0);
        }
        let mut thunks = Vec::new();
        for name in &library.names {
            match name.strip_prefix('#').and_then(|n| n.parse::<u16>().ok()) {
                Some(ordinal) => thunks.push(0x8000_0000 | u32::from(ordinal)),
                None => {
                    thunks.push(new_at.saturating_add(section.len() as u32));
                    section.extend_from_slice(&[0, 0]);
                    section.extend_from_slice(name.as_bytes());
                    section.push(0);
                    if section.len() % 2 == 1 {
                        section.push(0);
                    }
                }
            }
        }
        for (i, thunk) in thunks.iter().enumerate() {
            put32(&mut section, lookup + 4 * i, *thunk);
        }
        descriptors.push((lookup, name_at, library.at));
    }
    for (i, (lookup, name_at, at)) in descriptors.into_iter().enumerate() {
        put32(&mut section, i * 20, new_at + lookup as u32);
        put32(&mut section, i * 20 + 12, new_at + name_at as u32);
        put32(&mut section, i * 20 + 16, at);
    }
    let vsize = section.len() as u32;
    let whole = align_up(vsize, pe.section_align);
    let end = new_at as usize + whole as usize;
    // A header for the section, below the first section, and room for it.
    let table = pe.sec_table_off + sections * field::SECTION_SIZE;
    let lowest = pe.sections.iter().map(|s| s.vaddr).min().unwrap_or(0) as usize;
    if end > cap
        || table + field::SECTION_SIZE > lowest.min(image.len())
        || sections + 1 > crate::pe::LOADER_MAX_SECTIONS
    {
        return false;
    }

    let backup = (image[..lowest.min(image.len())].to_vec(), image.len());
    image.resize(end, 0);
    image[new_at as usize..new_at as usize + section.len()].copy_from_slice(&section);
    let header = &mut image[table..table + field::SECTION_SIZE];
    header.fill(0);
    header[..6].copy_from_slice(b".idata");
    put32(header, field::SECTION_VIRTUAL_SIZE, vsize);
    put32(header, field::SECTION_VIRTUAL_ADDRESS, new_at);
    put32(header, field::SECTION_RAW_SIZE, whole);
    put32(header, field::SECTION_RAW_POINTER, new_at);
    put32(header, 36, DATA_RW);
    let count = sections as u16 + 1;
    image[pe.pe_off + field::COFF_SECTIONS..][..2].copy_from_slice(&count.to_le_bytes());
    let opt = pe.pe_off + field::COFF_END;
    put32(
        image,
        opt + field::OPT_SIZE_OF_IMAGE,
        size_of_image.max(new_at + whole),
    );
    let directory = |i: usize| opt + field::OPT32_DIRECTORIES + 8 * i;
    let wanted = le32(image, opt + field::OPT32_DIRECTORY_COUNT).unwrap_or(0) as usize;
    let tables = libraries.iter().map(|l| l.at).min().unwrap_or(0)
        ..libraries
            .iter()
            .map(|l| l.at + 4 * (l.names.len() as u32 + 1))
            .max()
            .unwrap_or(0);
    if wanted > field::DIRECTORY_IMPORT {
        put32(image, directory(field::DIRECTORY_IMPORT), new_at);
        put32(
            image,
            directory(field::DIRECTORY_IMPORT) + 4,
            (libraries.len() as u32 + 1) * 20,
        );
    }
    if wanted > DIRECTORY_IAT {
        put32(image, directory(DIRECTORY_IAT), tables.start);
        put32(
            image,
            directory(DIRECTORY_IAT) + 4,
            tables.end - tables.start,
        );
    }
    // What a bound table said belongs to the tables as they were.
    if wanted > DIRECTORY_BOUND_IMPORT {
        put32(image, directory(DIRECTORY_BOUND_IMPORT), 0);
        put32(image, directory(DIRECTORY_BOUND_IMPORT) + 4, 0);
    }
    if reads_whole(image) {
        return true;
    }
    image.truncate(backup.1);
    let head = backup.0.len();
    image[..head].copy_from_slice(&backup.0);
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const KERNEL: u32 = 0x7000_0000;
    const RANGE: (u32, u32) = (0x7000_0000, 0x7100_0000);

    /// The export an address stands for: four of them.
    fn export_at(addr: u32) -> Option<(String, String)> {
        let of = |library: &str, name: &str| Some((library.to_string(), name.to_string()));
        match addr {
            KERNEL => of("kernel32.dll", "ExitProcess"),
            0x7000_0010 => of("kernel32.dll", "GetProcAddress"),
            0x7001_0000 => of("user32.dll", "MessageBoxA"),
            0x7001_0010 => of("user32.dll", "#17"),
            _ => None,
        }
    }

    /// A PE32 dumped in memory layout: headers, and one section at 0x1000 that
    /// holds the address tables the stub filled in, and a descriptor for each
    /// that names its library and has no lookup table.
    fn dump(tables: &[&[u32]]) -> Vec<u8> {
        let mut d = vec![0u8; 0x2000];
        d[..2].copy_from_slice(b"MZ");
        put32(&mut d, 0x3c, 0x80);
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        d[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
        d[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        d[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
        let opt = 0x98;
        d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
        put32(&mut d, opt + field::OPT_SECTION_ALIGNMENT, 0x1000);
        put32(&mut d, opt + field::OPT_FILE_ALIGNMENT, 0x1000);
        put32(&mut d, opt + field::OPT_SIZE_OF_IMAGE, 0x2000);
        put32(&mut d, opt + field::OPT_SIZE_OF_HEADERS, 0x1000);
        put32(&mut d, opt + field::OPT32_IMAGE_BASE, 0x40_0000);
        put32(&mut d, opt + field::OPT32_DIRECTORY_COUNT, 16);
        let section = opt + 0xe0;
        d[section..section + 5].copy_from_slice(b".data");
        put32(&mut d, section + field::SECTION_VIRTUAL_SIZE, 0x1000);
        put32(&mut d, section + field::SECTION_VIRTUAL_ADDRESS, 0x1000);
        put32(&mut d, section + field::SECTION_RAW_SIZE, 0x1000);
        put32(&mut d, section + field::SECTION_RAW_POINTER, 0x1000);
        // The tables from 0x1100, a zero slot after each; the descriptors at
        // 0x1400, the library names from 0x1500.
        let (mut at, mut descriptor, mut name) = (0x1100, 0x1400, 0x1500);
        for table in tables {
            for (i, v) in table.iter().enumerate() {
                put32(&mut d, at + 4 * i, *v);
            }
            put32(&mut d, descriptor + 12, name as u32);
            put32(&mut d, descriptor + 16, at as u32);
            d[name..name + 9].copy_from_slice(b"stub.dll\0");
            at += 4 * (table.len() + 1);
            descriptor += 20;
            name += 16;
        }
        put32(&mut d, opt + field::OPT32_DIRECTORIES + 8, 0x1400);
        put32(
            &mut d,
            opt + field::OPT32_DIRECTORIES + 12,
            (descriptor - 0x1400) as u32 + 20,
        );
        d
    }

    /// The libraries and what each imports, as the scanner reads them.
    fn listed(image: &[u8]) -> Vec<(String, Vec<String>)> {
        let pe = Pe::parse(image).unwrap();
        let dir = pe.directory(field::DIRECTORY_IMPORT).unwrap();
        let map = RvaMap::new(&pe, Reading::Clamscan);
        let read = imports::read(image, dir, &|rva| map.offset(rva), false, usize::MAX).unwrap();
        read.libraries
            .iter()
            .map(|l| {
                let names = l.functions.iter().map(|f| match f {
                    Function::Named { name, .. } => String::from_utf8_lossy(name).into_owned(),
                    Function::Ordinal { number, .. } => format!("#{number}"),
                    Function::Unread => "unread".to_string(),
                });
                (
                    String::from_utf8_lossy(l.name).into_owned(),
                    names.collect(),
                )
            })
            .collect()
    }

    /// The addresses of an address table are the exports they stand for.
    #[test]
    fn a_table_of_addresses_is_written_as_imports() {
        let mut image = dump(&[&[KERNEL, 0x7000_0010], &[0x7001_0000, 0x7001_0010]]);
        assert!(!reads_whole(&image));
        assert!(imports(&mut image, &export_at, RANGE, 1 << 20));
        assert!(reads_whole(&image));
        assert_eq!(
            listed(&image),
            [
                (
                    "kernel32.dll".to_string(),
                    vec!["ExitProcess".to_string(), "GetProcAddress".to_string()]
                ),
                (
                    "user32.dll".to_string(),
                    vec!["MessageBoxA".to_string(), "#17".to_string()]
                ),
            ]
        );
        // The address tables stay where the code reads them, and say where.
        let pe = Pe::parse(&image).unwrap();
        assert_eq!(pe.directory(DIRECTORY_IAT).map(|d| d.address), Some(0x1100));
        assert_eq!(pe.sections.len(), 2);
    }

    /// Slots under several sections are read once, and none is missed.
    #[test]
    fn slots_under_sections_that_overlap_are_read_once() {
        let mut image = dump(&[]);
        image[0x1000..].fill(0);
        for at in (0x1000..0x2000).step_by(4) {
            put32(&mut image, at, KERNEL);
        }
        let one = bound_slots(&image, &export_at, RANGE);
        assert_eq!(one.len(), 0x400);
        image[0x86..0x88].copy_from_slice(&40u16.to_le_bytes());
        for i in 0..40usize {
            let section = 0x98 + 0xe0 + 40 * i;
            // The last ones start further, one of them between two slots.
            let start = [0x1000, 0x1100, 0x1202][i.saturating_sub(37)];
            put32(&mut image, section + field::SECTION_VIRTUAL_SIZE, 0x1000);
            put32(&mut image, section + field::SECTION_VIRTUAL_ADDRESS, start);
        }
        let reads = std::cell::Cell::new(0);
        let counted = |addr| {
            reads.set(reads.get() + 1);
            export_at(addr)
        };
        assert_eq!(bound_slots(&image, &counted, RANGE), one);
        assert_eq!(reads.get(), one.len());
    }

    /// A table that reads is left as it is, and so is an image with nothing
    /// that stands for an export.
    #[test]
    fn a_table_that_reads_or_no_exports_leave_the_image_as_it_is() {
        let none = dump(&[&[0x1234, 0x5678]]);
        let mut image = none.clone();
        assert!(!imports(&mut image, &export_at, RANGE, 1 << 20));
        assert_eq!(image, none);
        let mut done = dump(&[&[KERNEL, 0x7000_0010]]);
        assert!(imports(&mut done, &export_at, RANGE, 1 << 20));
        let again = done.clone();
        assert!(!imports(&mut done, &export_at, RANGE, 1 << 20));
        assert_eq!(done, again);
        // One import is a table of one slot, which a descriptor of the image
        // points to; one that nothing points to is a pointer, not a table.
        let mut one = dump(&[&[KERNEL]]);
        assert!(imports(&mut one, &export_at, RANGE, 1 << 20));
        assert_eq!(listed(&one).len(), 1);
        let mut lone = dump(&[&[0, 0]]);
        put32(&mut lone, 0x1300, KERNEL);
        assert!(!imports(&mut lone, &export_at, RANGE, 1 << 20));
        // Not the room the new section takes.
        let mut small = dump(&[&[KERNEL, 0x7000_0010]]);
        let before = small.clone();
        assert!(!imports(&mut small, &export_at, RANGE, 0x2000));
        assert_eq!(small, before);
    }

    /// The names of a dump full of addresses are not gathered past what fits.
    #[test]
    fn names_that_do_not_fit_are_not_gathered() {
        let mut image = dump(&[]);
        for at in (0x1000..0x2000).step_by(4) {
            put32(&mut image, at, KERNEL);
        }
        let reads = std::cell::Cell::new(0);
        let counted = |addr| {
            reads.set(reads.get() + 1);
            export_at(addr)
        };
        assert!(!imports(&mut image, &counted, RANGE, 0x2000 + 90));
        // Once to find each slot, then the five that fit and one more.
        assert_eq!(reads.get(), 0x400 + 6);
    }
}
