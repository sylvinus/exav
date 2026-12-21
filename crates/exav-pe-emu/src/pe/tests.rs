use super::resources::Tree;
use super::*;

fn put(v: &mut [u8], at: usize, bytes: &[u8]) {
    v[at..at + bytes.len()].copy_from_slice(bytes);
}

const PE_AT: usize = 0x40;
const OPT: usize = PE_AT + 24;
const SECTION: usize = field::SECTION_SIZE;

/// A PE32 with the given sections as `(vsize, vaddr, raw size, raw
/// pointer)` and an optional header of `optional` bytes.
fn image(optional: usize, sections: &[(u32, u32, u32, u32)]) -> Vec<u8> {
    let mut f = vec![0u8; OPT + optional + sections.len() * SECTION + 0x20];
    put(&mut f, 0, b"MZ");
    put(&mut f, 0x3c, &(PE_AT as u32).to_le_bytes());
    put(&mut f, PE_AT, b"PE\0\0");
    put(&mut f, PE_AT + 4, &0x14cu16.to_le_bytes());
    put(&mut f, PE_AT + 6, &(sections.len() as u16).to_le_bytes());
    put(&mut f, PE_AT + 20, &(optional as u16).to_le_bytes());
    if optional >= 2 {
        put(&mut f, OPT, &PE32.to_le_bytes());
    }
    for (i, (vsize, vaddr, raw_size, raw)) in sections.iter().enumerate() {
        let s = OPT + optional + i * SECTION;
        put(&mut f, s, b".text");
        put(&mut f, s + 8, &vsize.to_le_bytes());
        put(&mut f, s + 12, &vaddr.to_le_bytes());
        put(&mut f, s + 16, &raw_size.to_le_bytes());
        put(&mut f, s + 20, &raw.to_le_bytes());
    }
    f
}

fn set32(f: &mut [u8], at: usize, v: u32) {
    put(f, at, &v.to_le_bytes());
}

fn read(f: &[u8]) -> Option<Pe> {
    Pe::parse(f)
}

#[test]
fn the_fields_are_read() {
    let mut f = image(0xe0, &[(0x300, 0x1000, 0x200, 0x400)]);
    put(&mut f, OPT + 2, &[14, 29]);
    set32(&mut f, OPT + 16, 0x1234);
    set32(&mut f, OPT + 28, 0x40_0000);
    set32(&mut f, OPT + 32, 0x1000);
    set32(&mut f, OPT + 36, 0x200);
    set32(&mut f, OPT + 56, 0x3000);
    set32(&mut f, OPT + 60, 0x400);
    set32(&mut f, OPT + 64, 0xabcd);
    put(&mut f, OPT + 68, &3u16.to_le_bytes());
    set32(&mut f, OPT + 92, 16);
    set32(&mut f, OPT + 96 + 8, 0x5000);
    set32(&mut f, OPT + 96 + 12, 0x77);
    let pe = read(&f).unwrap();
    assert_eq!(
        (pe.machine, pe.section_count, pe.e_lfanew),
        (0x14c, 1, 0x40)
    );
    assert_eq!(pe.optional_size, 0xe0);
    let o = pe.optional.as_ref().unwrap();
    assert_eq!((o.magic, o.linker), (PE32, (14, 29)));
    assert_eq!((o.entry_point, o.image_base), (0x1234, 0x40_0000));
    assert_eq!(
        (o.section_alignment, o.file_alignment, o.size_of_image),
        (0x1000, 0x200, 0x3000)
    );
    assert_eq!(
        (o.size_of_headers, o.checksum, o.subsystem),
        (0x400, 0xabcd, 3)
    );
    assert_eq!(o.directory_count, 16);
    assert_eq!(
        pe.directory(1),
        Some(DataDirectory {
            address: 0x5000,
            size: 0x77
        })
    );
    let s = &pe.sections[0];
    assert_eq!(s.name_bytes(), b".text");
    assert_eq!(
        (s.virtual_size, s.virtual_address, s.raw_size, s.raw_pointer),
        (0x300, 0x1000, 0x200, 0x400)
    );
    assert_eq!(pe.section_table_at(), OPT + 0xe0);
    assert_eq!(pe.checksum_at(), Some(OPT + 64));
    assert_eq!(pe.certificate_entry_at(), Some(OPT + 96 + 32));
}

#[test]
fn a_pe32_plus_has_its_directories_after_the_count_at_108() {
    let mut f = image(0xf0, &[]);
    put(&mut f, OPT, &PE32_PLUS.to_le_bytes());
    set32(&mut f, OPT + 92, 16);
    set32(&mut f, OPT + 108, 2);
    set32(&mut f, OPT + 112 + 8, 0x5000);
    put(&mut f, OPT + 24, &0x1_4000_0000u64.to_le_bytes());
    let pe = read(&f).unwrap();
    assert!(pe.is_64());
    let o = pe.optional.as_ref().unwrap();
    assert_eq!(
        (o.directory_count, o.image_base, o.base_of_data),
        (2, 0x1_4000_0000, None)
    );
    assert_eq!(pe.directory(1).map(|d| d.address), Some(0x5000));
    assert_eq!(pe.directory(2), None, "the count is 2");
    assert_eq!(pe.certificate_entry_at(), Some(OPT + 112 + 32));
}

#[test]
fn what_is_not_an_image_is_none() {
    let ok = image(0xe0, &[(1, 0x1000, 1, 0x400)]);
    assert!(read(&ok).is_some());
    let mut f = ok.clone();
    f[1] = b'Y';
    assert!(read(&f).is_none());
    let mut f = ok.clone();
    f[PE_AT + 2] = 1;
    assert!(read(&f).is_none());
    let mut f = ok.clone();
    set32(&mut f, 0x3c, u32::MAX);
    assert!(read(&f).is_none());
    assert!(read(&[]).is_none());
    assert!(read(b"MZ").is_none());
    // An optional header size of 0 is a PE with no optional header.
    let pe = read(&image(0, &[])).unwrap();
    assert!(pe.optional.is_none());
    assert_eq!(pe.directory(0), None);
}

/// The magic is the file's, and anything but the PE32+ one is laid out as a
/// PE32: clamscan and yara-x read such a file as one.
#[test]
fn another_magic_is_laid_out_as_pe32_and_reported_as_it_is() {
    let mut f = image(0xe0, &[]);
    put(&mut f, OPT, &0x107u16.to_le_bytes());
    set32(&mut f, OPT + 16, 0x99);
    set32(&mut f, OPT + 36, 0x200);
    set32(&mut f, OPT + 92, 16);
    set32(&mut f, OPT + 96 + 8, 0x5000);
    let pe = read(&f).unwrap();
    let o = pe.optional.as_ref().unwrap();
    assert_eq!(o.magic, 0x107);
    assert_eq!(
        (o.entry_point, o.file_alignment, o.directory_count),
        (0x99, 0x200, 16)
    );
    assert!(!pe.is_64());
    assert_eq!(pe.directory(1).map(|d| d.address), Some(0x5000));
}

/// A field is read where the format puts it, whatever `SizeOfOptionalHeader`
/// says; the section table starts where that size says.
#[test]
fn the_optional_header_size_places_the_sections_and_bounds_no_field() {
    let mut f = image(0x60, &[(0x10, 0x1000, 0x10, 0x400)]);
    set32(&mut f, OPT + 16, 7);
    set32(&mut f, OPT + 92, 16);
    let pe = read(&f).unwrap();
    let o = pe.optional.as_ref().unwrap();
    assert_eq!((o.entry_point, o.directory_count), (7, 16));
    assert_eq!(pe.sections.len(), 1);
    assert_eq!(pe.sections[0].virtual_address, 0x1000);
    // The entries of the table are those the bytes hold, the section table
    // among them, and the declared size says which lie inside the header.
    assert!(pe.directory(0).is_some());
    assert_eq!(pe.directory_in_header(0), None);
    assert!(pe.directory_raw(0).is_some());
}

/// An entry of the data directories is in the header when all of it lies
/// inside the declared size.
#[test]
fn a_directory_in_the_header_lies_inside_the_declared_size() {
    // The second entry is at 96 + 8 to 96 + 16.
    for (size, in_header, counted) in [(96 + 15, false, true), (96 + 16, true, true)] {
        let mut f = image(size, &[(1, 0x1000, 1, 0x400)]);
        f.resize(OPT + 0x100, 0);
        set32(&mut f, OPT + 92, 16);
        set32(&mut f, OPT + 96 + 8, 0x5000);
        let pe = read(&f).unwrap();
        assert_eq!(pe.directory(1).is_some(), counted, "size {size}");
        assert_eq!(
            pe.directory_in_header(1).is_some(),
            in_header,
            "size {size}"
        );
    }
    // The count bounds both.
    let mut f = image(0xe0, &[]);
    set32(&mut f, OPT + 92, 1);
    set32(&mut f, OPT + 96 + 8, 0x5000);
    let pe = read(&f).unwrap();
    assert_eq!(pe.directory(1), None);
    assert_eq!(pe.directory_in_header(1), None);
    assert_eq!(pe.directory_raw(1).map(|d| d.address), Some(0x5000));
}

#[test]
fn a_directory_count_beyond_16_gives_16_entries() {
    let mut f = image(0x100, &[]);
    set32(&mut f, OPT + 92, u32::MAX);
    let pe = read(&f).unwrap();
    let o = pe.optional.as_ref().unwrap();
    assert_eq!(o.directory_count, u32::MAX);
    assert!(pe.directory(15).is_some());
    assert_eq!(pe.directory(16), None);
    assert!(!o.directories_cut);
}

/// The table of data directories that the end of the file cuts is not all
/// there; what is there is read.
#[test]
fn directories_cut_by_the_end_of_the_file_are_marked() {
    let mut f = image(0xe0, &[]);
    set32(&mut f, OPT + 92, 16);
    f.truncate(OPT + 96 + 3 * 8 + 4);
    let pe = read(&f).unwrap();
    assert!(pe.optional.as_ref().unwrap().directories_cut);
    assert!(pe.directory(2).is_some());
    assert_eq!(pe.directory(3), None);
    // The fixed fields of an optional header the file does not hold are no
    // PE.
    let mut f = image(0xe0, &[]);
    f.truncate(OPT + 90);
    assert!(read(&f).is_none());
}

/// The count is the file's; the sections are those that are there.
#[test]
fn a_section_table_cut_by_the_end_of_the_file_has_fewer_sections() {
    let mut f = image(0xe0, &[(1, 0x1000, 1, 0x400), (1, 0x2000, 1, 0x400)]);
    f.truncate(OPT + 0xe0 + SECTION + 10);
    let pe = read(&f).unwrap();
    assert_eq!(
        (pe.section_count, pe.sections.len(), pe.sections_cut),
        (2, 1, true)
    );
    let whole = read(&image(0xe0, &[(1, 0x1000, 1, 0x400)])).unwrap();
    assert!(!whole.sections_cut);
}

/// There is no section count bound: a caller that wants one checks it.
#[test]
fn the_section_count_is_not_bounded() {
    for n in [96, 97, 200] {
        let pe = read(&image(0xe0, &vec![(1, 0x1000, 1, 0x400); n])).unwrap();
        assert_eq!(pe.sections.len(), n);
    }
    assert!(read(&image(0xe0, &[])).unwrap().sections.is_empty());
}

/// A name that starts with `/` is the eight bytes it is, whether or not a
/// number follows: the string table is not read.
#[test]
fn a_section_name_is_the_eight_bytes_it_is() {
    for name in [
        &b"/zz"[..],
        b"/4",
        b"//AAAAAE",
        b"\xff\xfe.text",
        b"/999999",
    ] {
        let mut f = image(0xe0, &[(1, 0x1000, 1, 0x400)]);
        put(&mut f, OPT + 0xe0, &[0; 8]);
        put(&mut f, OPT + 0xe0, name);
        let pe = read(&f).unwrap();
        assert_eq!(pe.sections[0].name_bytes(), name);
    }
}

/// The headers end after the section table the COFF header declares.
#[test]
fn the_headers_end_after_the_declared_section_table() {
    let f = image(0xe0, &[(1, 0x1000, 1, 0x400), (1, 0x2000, 1, 0x400)]);
    let window = |off: usize, len: usize| slice_window(&f, off, len);
    let end = OPT + 0xe0 + 2 * SECTION;
    assert_eq!(Pe::header_len(&window, f.len()), Some(end));
    assert_eq!(Pe::header_len(&window, end), Some(end));
    assert_eq!(
        Pe::header_len(&window, end - 1),
        None,
        "the table runs past the object"
    );
    let mut bad = f.clone();
    bad[PE_AT + 3] = 1;
    let window = |off: usize, len: usize| slice_window(&bad, off, len);
    assert_eq!(Pe::header_len(&window, bad.len()), None);
    let window = |off: usize, len: usize| slice_window(b"MZ", off, len);
    assert_eq!(Pe::header_len(&window, 2), None);
}

#[test]
fn a_header_inside_the_dos_header_is_read() {
    let f = image(0xe0, &[(1, 0x1000, 1, 0x400)]);
    let mut moved = vec![0u8; f.len()];
    moved[..2].copy_from_slice(b"MZ");
    moved[0x0c..0x0c + (f.len() - PE_AT)].copy_from_slice(&f[PE_AT..]);
    set32(&mut moved, 0x3c, 0x0c);
    let pe = read(&moved).unwrap();
    assert_eq!((pe.e_lfanew, pe.sections.len()), (0x0c, 1));
    assert_eq!(pe.section_table_at(), 0x0c + 24 + 0xe0);
}

/// Offsets sum two `u32` fields: that must not wrap on a 32-bit target.
#[test]
fn extreme_values_do_not_overflow() {
    let f = image(
        0xe0,
        &[
            (u32::MAX, 0, u32::MAX, u32::MAX),
            (u32::MAX, u32::MAX, 1, 1),
        ],
    );
    let pe = read(&f).unwrap();
    let map = RvaMap::new(&pe, Reading::Loader);
    assert_eq!(map.offset(0), usize::try_from(u32::MAX).ok());
    // Past what `usize` holds, on a 32-bit one: where no object reaches.
    let past = usize::try_from(u64::from(u32::MAX) + 5).unwrap_or(usize::MAX);
    assert_eq!(map.offset(5), Some(past));
    assert_eq!(map.offset(u32::MAX), Some(1));
    for reading in [Reading::Clamscan, Reading::YaraX] {
        let map = RvaMap::new(&pe, reading);
        for rva in [0, 5, 0x1000, u32::MAX - 1, u32::MAX] {
            let _ = map.offset(rva);
            let _ = map.entry(rva);
        }
    }
    let mut f = image(0xe0, &[]);
    put(&mut f, PE_AT + 20, &u16::MAX.to_le_bytes());
    assert!(read(&f).is_some());
    // The PE header at the top of the address space.
    let mut f = image(0xe0, &[]);
    set32(&mut f, 0x3c, u32::MAX - 3);
    assert!(read(&f).is_none());
}

/// A section whose data is mapped past what a 32-bit `usize` holds keeps the
/// address: the section that maps it first (the loader) or last (clamscan)
/// answers, with an offset no object reaches, whatever the width, and not the
/// next one that overlaps it. The entry point is in `u64`.
#[test]
fn an_offset_past_usize_does_not_pass_the_address_to_another_section() {
    let past = u64::from(u32::MAX) - 0x7ff + 0x900;
    assert!(past > u64::from(u32::MAX));
    let far = (0x1000, 0x1000, 0x1000, 0xffff_f800);
    let near = (0x1000, 0x1000, 0x1000, 0x400);
    let narrow = usize::try_from(past).unwrap_or(usize::MAX);
    // The loader takes the first, clamscan the last.
    let map = mapped(&[far, near], 0, 0x1000, 0x400, Reading::Loader);
    assert_eq!(map.offset(0x1900), Some(narrow));
    let map = mapped(&[near, far], 0, 0x1000, 0x400, Reading::Clamscan);
    assert_eq!(map.offset(0x1900), Some(narrow));
    assert_eq!(map.entry(0x1900), Some(past));
}

/// A PE cut anywhere, or with any byte of its headers set to an extreme, is
/// read to an answer and not to a panic.
#[test]
fn a_pe_cut_or_changed_anywhere_is_read_without_a_panic() {
    for magic in [PE32, PE32_PLUS] {
        let mut f = image(
            if magic == PE32 { 0xe0 } else { 0xf0 },
            &[(0x1000, 0x1000, 0x200, 0x200); 3],
        );
        put(&mut f, OPT, &magic.to_le_bytes());
        set32(&mut f, OPT + 92, 16);
        let walk = |f: &[u8]| {
            if let Some(pe) = Pe::parse(f) {
                for reading in [Reading::Loader, Reading::Clamscan, Reading::YaraX] {
                    let map = RvaMap::new(&pe, reading);
                    for rva in [0, 1, 0x1000, 0x11ff, 0x2fff, u32::MAX] {
                        let _ = (map.offset(rva), map.entry(rva));
                    }
                }
                for i in 0..20 {
                    let _ = (
                        pe.directory(i),
                        pe.directory_in_header(i),
                        pe.directory_raw(i),
                    );
                }
                let _ = (
                    pe.checksum_at(),
                    pe.certificate_entry_at(),
                    pe.section_index(0x1000),
                );
            }
        };
        for cut in 0..=f.len() {
            walk(&f[..cut]);
        }
        for at in 0..f.len() {
            for byte in [0x00, 0x7f, 0x80, 0xff] {
                let mut bad = f.clone();
                bad[at] = byte;
                walk(&bad);
            }
        }
    }
}

// ---- the maps --------------------------------------------------------------

fn loader(f: &[u8]) -> (Pe, RvaMap) {
    let pe = read(f).unwrap();
    let map = RvaMap::new(&pe, Reading::Loader);
    (pe, map)
}

#[test]
fn the_loader_maps_inside_the_page_of_the_virtual_size_and_the_raw_size() {
    let (pe, map) = loader(&image(0xe0, &[(0x100, 0x1000, 0x200, 0x400)]));
    assert_eq!(map.offset(0x1000), Some(0x400));
    assert_eq!(map.offset(0x10ff), Some(0x4ff));
    // Past the virtual size, in its page and in the raw data.
    assert_eq!(map.offset(0x1100), Some(0x500));
    assert_eq!(map.offset(0x11ff), Some(0x5ff));
    // Past the raw data, in the page: zeros in memory.
    assert_eq!(map.offset(0x1200), None);
    assert_eq!(map.offset(0xfff), None);
    assert_eq!(pe.section_index(0x1200), Some(0));
    assert_eq!(pe.section_index(0x1fff), Some(0));
    assert_eq!(pe.section_index(0x2000), None);

    // Raw data past the page is not in the section.
    let (pe, map) = loader(&image(0xe0, &[(0x100, 0x1000, 0x2000, 0x400)]));
    assert_eq!(map.offset(0x1fff), Some(0x13ff));
    assert_eq!(map.offset(0x2000), None);
    assert_eq!(pe.section_index(0x2000), None);

    // Past the raw data, inside the virtual size.
    let (pe, map) = loader(&image(0xe0, &[(0x1800, 0x1000, 0x200, 0x400)]));
    assert_eq!(map.offset(0x11ff), Some(0x5ff));
    assert_eq!(map.offset(0x1200), None);
    assert_eq!(pe.section_index(0x27ff), Some(0));
    assert_eq!(pe.section_index(0x3000), None);
}

#[test]
fn the_loader_maps_an_address_below_the_size_of_headers_to_the_same_offset() {
    let mut f = image(0xe0, &[(0x100, 0x1000, 0x200, 0x400)]);
    set32(&mut f, OPT + 60, 0x400);
    let (pe, map) = loader(&f);
    assert_eq!(map.offset(0), Some(0));
    assert_eq!(map.offset(0x3ff), Some(0x3ff));
    // The size of headers is the first address that is not theirs, and the gap
    // up to the first section maps nothing.
    assert_eq!(map.offset(0x400), None);
    assert_eq!(map.offset(0x1000), Some(0x400));
    // The headers are not a section.
    assert_eq!(pe.section_index(0x10), None);
    // No size of headers: no header region.
    set32(&mut f, OPT + 60, 0);
    assert_eq!(loader(&f).1.offset(0x10), None);
    // No optional header: none either.
    let pe = read(&image(0, &[])).unwrap();
    assert_eq!(RvaMap::new(&pe, Reading::Loader).offset(0x10), None);
}

/// A section is mapped over the headers: where one starts inside them, its
/// answer stands, and the headers answer below it.
#[test]
fn a_section_inside_the_headers_is_answered_before_them() {
    let mut f = image(0xe0, &[(0x200, 0x300, 0x200, 0x800)]);
    set32(&mut f, OPT + 60, 0x400);
    let (_, map) = loader(&f);
    assert_eq!(map.offset(0x310), Some(0x810));
    assert_eq!(map.offset(0x2f0), Some(0x2f0));
    assert_eq!(map.offset(0x400), Some(0x900));
}

#[test]
fn a_section_with_no_virtual_size_is_as_long_as_its_raw_data() {
    let (pe, map) = loader(&image(0xe0, &[(0, 0x1000, 0x200, 0x400)]));
    assert_eq!(map.offset(0x11ff), Some(0x5ff));
    assert_eq!(map.offset(0x1200), None);
    assert_eq!(pe.section_index(0x1200), Some(0));
    assert_eq!(pe.section_index(0x2000), None);
    // Neither: nothing is in it.
    let (pe, map) = loader(&image(0xe0, &[(0, 0x1000, 0, 0x400)]));
    assert_eq!(map.offset(0x1000), None);
    assert_eq!(pe.section_index(0x1000), None);
}

#[test]
fn the_loader_takes_the_first_section_that_maps_the_address() {
    let (pe, map) = loader(&image(
        0xe0,
        &[(0x100, 0x1000, 0, 0x400), (0x100, 0x1000, 0x100, 0x800)],
    ));
    assert_eq!(pe.section_index(0x1000), Some(0));
    assert_eq!(map.offset(0x1010), Some(0x810));
}

/// A PE32 whose sections are as given and whose alignments and size of
/// headers are as given.
fn mapped(
    sections: &[(u32, u32, u32, u32)],
    falign: u32,
    salign: u32,
    of_headers: u32,
    reading: Reading,
) -> RvaMap {
    let mut f = image(0xe0, sections);
    set32(&mut f, OPT + 32, salign);
    set32(&mut f, OPT + 36, falign);
    set32(&mut f, OPT + 60, of_headers);
    RvaMap::new(&read(&f).unwrap(), reading)
}

/// The last section that holds an address maps it, as clamscan does, and a
/// section with no raw data maps nothing.
#[test]
fn clamscan_takes_the_last_section_that_maps_the_address_and_none_without_raw_data() {
    let two = [
        (0x1000, 0x1000, 0x200, 0x400),
        (0x1000, 0x1000, 0x200, 0x800),
    ];
    let map = mapped(&two, 0x200, 0x1000, 0x400, Reading::Clamscan);
    assert_eq!(map.offset(0x1010), Some(0x810));
    assert_eq!(map.entry(0x1010), Some(0x810));
    // Nothing maps through a section with no raw data, whatever it lists.
    let rawless = [(0x1000, 0x1000, 0x200, 0x400), (0x1000, 0x1000, 0, 0x800)];
    let map = mapped(&rawless, 0x200, 0x1000, 0x400, Reading::Clamscan);
    assert_eq!(map.offset(0x1010), Some(0x410));
    assert_eq!(map.entry(0x1010), Some(0x410));
    let alone = [(0x1000, 0x1000, 0, 0x400)];
    let map = mapped(&alone, 0x200, 0x1000, 0x400, Reading::Clamscan);
    assert_eq!((map.offset(0x1010), map.entry(0x1010)), (None, None));
}

/// A section's data starts at its pointer rounded down by the file alignment
/// as clamscan 1.4.3 places it (measured), and the rule of yara-x differs.
#[test]
fn the_data_of_a_section_starts_where_each_reference_puts_it() {
    for (file, sect, pointer, clamscan, yarax) in [
        (0x200, 0x200, 0x7f0, 0x600, 0x600),
        (0x200, 0x1000, 0x7f0, 0x600, 0x600),
        (0x100, 0x200, 0x7f0, 0x700, 0x700),
        (0x100, 0x1000, 0x7f0, 0x700, 0x600),
        (0x80, 0x200, 0xbff, 0xb80, 0xb80),
        (0x4, 0x200, 0xbff, 0xbfc, 0xbfc),
        (0x1, 0x200, 0xbff, 0xbff, 0xbff),
        (0, 0x200, 0xbff, 0xbff, 0xbff),
        (0, 0x1000, 0xbff, 0xbff, 0xa00),
        (0x180, 0x200, 0xbff, 0xa00, 0xa80),
        (0x300, 0x200, 0xbff, 0xa00, 0xa00),
        (0x400, 0x200, 0xfff, 0xc00, 0xe00),
        (0x800, 0x200, 0xfff, 0xe00, 0xe00),
        (0x1000, 0x1000, 0xfff, 0xe00, 0xe00),
        (0x10000, 0x1000, 0xbff, 0xa00, 0xa00),
    ] {
        let what =
            format!("file alignment {file:#x}, section alignment {sect:#x}, pointer {pointer:#x}");
        assert_eq!(data_start(pointer, file), clamscan, "clamscan: {what}");
        let section = [(0x1000, 0x1000, 0x1000, pointer)];
        let map = mapped(&section, file, sect, 0x400, Reading::YaraX);
        assert_eq!(map.offset(0x1000), Some(yarax), "yara-x: {what}");
        let map = mapped(&section, file, sect, 0x400, Reading::Clamscan);
        assert_eq!(
            map.entry(0x1000),
            Some(clamscan as usize as u64),
            "clamscan entry: {what}"
        );
    }
}

/// How far the headers map: the span clamscan and libyara both read.
#[test]
fn the_headers_map_as_far_as_clamscan_and_libyara_both_read() {
    for (of_headers, alignment, first, want) in [
        // Rounded up to the section alignment.
        (0x200, 0x1000, 0x1000, 0x1000),
        (0x1001, 0x1000, 0x3000, 0x2000),
        // But not to one that is not a power of two, or is 0.
        (0x201, 0x300, 0x1000, 0x201),
        (0x200, 0, 0x1000, 0x200),
        // Not past the lowest section.
        (0x2000, 0x1000, 0x1000, 0x1000),
        (0x400, 0x1000, 0x800, 0x800),
        // A low alignment, which a PE may have.
        (0x200, 0x200, 0x400, 0x200),
        (0x300, 0x200, 0x1000, 0x400),
        (0, 0x1000, 0x1000, 0),
    ] {
        let sections = [(0x1000, first, 0x200, 0x400)];
        let map = mapped(&sections, 0x200, alignment, of_headers, Reading::Clamscan);
        let what = format!("{of_headers:#x} {alignment:#x} {first:#x}");
        // The entry point is in the headers below `want` and nowhere else
        // before the first section.
        if want > 0 {
            assert_eq!(map.entry(want - 1), Some(u64::from(want - 1)), "{what}");
        }
        if want < first {
            assert_eq!(map.entry(want), None, "{what}");
        }
    }
    // The lowest section is not the first in the table; none at all.
    let two = [
        (0x1000, 0x5000, 0x200, 0x400),
        (0x1000, 0x1000, 0x200, 0x400),
    ];
    let map = mapped(&two, 0x200, 0x4000, 0x200, Reading::Clamscan);
    assert_eq!(map.entry(0xfff), Some(0xfff));
    assert_eq!(map.entry(0x1000), Some(0x400));
    let map = mapped(&[], 0x200, 0x4000, 0x200, Reading::Clamscan);
    assert_eq!(map.entry(0x3fff), Some(0x3fff));
    assert_eq!(map.entry(0x4000), None);
}

/// yara-x reads the first 96 sections, and the section that starts last of
/// those that hold an address maps it.
#[test]
fn yarax_reads_the_first_96_sections() {
    let mut sections = vec![(0x100, 0x1000, 0x100, 0x400); 96];
    sections.push((0x1000, 0x8000, 0x200, 0x2000));
    let map = mapped(&sections, 0x200, 0x1000, 0x400, Reading::YaraX);
    assert_eq!(map.offset(0x1010), Some(0x410));
    assert_eq!(map.offset(0x8010), None, "the 97th is not read");
    let map = mapped(&sections, 0x200, 0x1000, 0x400, Reading::Clamscan);
    assert_eq!(map.offset(0x8010), Some(0x2010), "the others read it");
    // Of two that hold an address, the one that starts later.
    let two = [
        (0x1000, 0x1000, 0x100, 0x400),
        (0x1000, 0x1800, 0x100, 0x800),
    ];
    let map = mapped(&two, 0x200, 0x1000, 0x400, Reading::YaraX);
    assert_eq!(map.offset(0x1810), Some(0x810));
    assert_eq!(map.offset(0x1010), Some(0x410));
}

// ---- the tables ------------------------------------------------------------

/// An import table in a flat object where an RVA is its own offset: one
/// descriptor per entry of `libraries`, each with its thunks, then a null
/// descriptor.
fn imports_of(libraries: &[(&str, &[Option<&str>])], wide: bool) -> (Vec<u8>, DataDirectory) {
    let width = if wide { 8 } else { 4 };
    let descriptors = 0x100;
    let mut data = vec![0u8; 0x100 + 20 * (libraries.len() + 1)];
    let mut at = data.len();
    let mut rvas = Vec::new();
    for (name, functions) in libraries {
        let name_at = at;
        data.extend_from_slice(name.as_bytes());
        data.push(0);
        let mut thunks = Vec::new();
        for function in *functions {
            match function {
                Some(function) => {
                    let entry = data.len();
                    data.extend_from_slice(&[0, 0]);
                    data.extend_from_slice(function.as_bytes());
                    data.push(0);
                    thunks.push(entry as u64);
                }
                None => thunks.push(1 << (8 * width - 1) | 7),
            }
        }
        data.resize(data.len().next_multiple_of(8), 0);
        let table = data.len();
        for thunk in thunks {
            data.extend_from_slice(&thunk.to_le_bytes()[..width]);
        }
        data.extend_from_slice(&[0; 8]);
        rvas.push((name_at, table));
        at = data.len();
    }
    for (i, (name, table)) in rvas.into_iter().enumerate() {
        let d = descriptors + 20 * i;
        set32(&mut data, d, table as u32);
        set32(&mut data, d + 12, name as u32);
        set32(&mut data, d + 16, table as u32);
    }
    let size = 20 * (libraries.len() as u32 + 1);
    (
        data,
        DataDirectory {
            address: descriptors as u32,
            size,
        },
    )
}

#[test]
fn an_import_table_lists_its_libraries_and_functions() {
    for wide in [false, true] {
        let (data, dir) = imports_of(
            &[
                ("a.dll", &[Some("F"), None, Some("G")]),
                ("b.dll", &[Some("H")]),
            ],
            wide,
        );
        let imports =
            imports::read(&data, dir, &|rva| Some(rva as usize), wide, usize::MAX).unwrap();
        assert!(!imports.fault);
        let names: Vec<_> = imports.libraries.iter().map(|l| l.name).collect();
        assert_eq!(names, [&b"a.dll"[..], b"b.dll"]);
        let shape: Vec<_> = imports
            .libraries
            .iter()
            .map(|l| {
                l.functions
                    .iter()
                    .map(|f| match f {
                        imports::Function::Named { name, .. } => {
                            String::from_utf8_lossy(name).to_string()
                        }
                        imports::Function::Ordinal { number, .. } => format!("#{number}"),
                        imports::Function::Unread => "?".to_string(),
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(shape, [vec!["F", "#7", "G"], vec!["H"]], "wide {wide}");
    }
}

/// A table that would take more memory than allowed is refused, and a
/// directory that maps nowhere is malformed.
#[test]
fn an_import_table_is_bounded_by_the_room_and_by_its_mapping() {
    let (data, dir) = imports_of(&[("a.dll", &[Some("F"), Some("G")])], false);
    let cost = imports::LIBRARY_COST + 2 * imports::FUNCTION_COST;
    assert!(imports::read(&data, dir, &|rva| Some(rva as usize), false, cost).is_ok());
    assert_eq!(
        imports::read(&data, dir, &|rva| Some(rva as usize), false, cost - 1).err(),
        Some(Unread::TooLarge)
    );
    assert_eq!(
        imports::read(&data, dir, &|_| None, false, usize::MAX).err(),
        Some(Unread::Malformed)
    );
}

/// One export, `Func` of `x.dll`, in a flat object where an RVA is its own
/// offset, over a PE of one section that maps all of it.
fn exporting() -> (Vec<u8>, DataDirectory, RvaMap) {
    let mut data = vec![0u8; 0x400];
    let dir = 0x100;
    set32(&mut data, dir + 12, 0x1c0);
    set32(&mut data, dir + 16, 1);
    set32(&mut data, dir + 20, 1);
    set32(&mut data, dir + 24, 1);
    set32(&mut data, dir + 28, 0x1b0);
    set32(&mut data, dir + 32, 0x1b4);
    set32(&mut data, dir + 36, 0x1b8);
    set32(&mut data, 0x1b0, 0x1000);
    set32(&mut data, 0x1b4, 0x1d0);
    put(&mut data, 0x1c0, b"x.dll\0");
    put(&mut data, 0x1d0, b"Func\0");
    // One section at RVA 0 that holds the whole object.
    let f = image(0xe0, &[(0x400, 0, 0x400, 0)]);
    let map = RvaMap::new(&Pe::parse(&f).unwrap(), Reading::YaraX);
    (
        data,
        DataDirectory {
            address: dir as u32,
            size: 40,
        },
        map,
    )
}

#[test]
fn an_export_table_lists_its_functions_with_their_names_and_ordinals() {
    let (data, dir, map) = exporting();
    let exports = exports::read(&data, dir, &map, usize::MAX).unwrap();
    assert_eq!(exports.len(), 1);
    assert_eq!(
        (exports[0].ordinal, exports[0].rva, exports[0].name),
        (1, 0x1000, Some("Func"))
    );
    assert!(
        exports::read(
            &data,
            DataDirectory {
                address: 0,
                size: 40
            },
            &map,
            usize::MAX
        )
        .unwrap()
        .is_empty()
    );
    let cost = exports::EXPORT_COST;
    assert!(exports::read(&data, dir, &map, cost).is_ok());
    assert_eq!(
        exports::read(&data, dir, &map, cost - 1).err(),
        Some(Unread::TooLarge)
    );
    let nowhere = DataDirectory {
        address: 0x9000,
        size: 40,
    };
    assert_eq!(
        exports::read(&data, nowhere, &map, usize::MAX).err(),
        Some(Unread::Malformed)
    );
}

/// A resource tree of `entries` entries that all point back at the directory
/// that lists them.
fn looping(entries: u16) -> Vec<u8> {
    let mut d = vec![0u8; 16];
    d[14..16].copy_from_slice(&entries.to_le_bytes());
    for i in 0..entries {
        d.extend_from_slice(&u32::from(i).to_le_bytes());
        d.extend_from_slice(&(1u32 << 31).to_le_bytes());
    }
    d
}

/// A tree that lists itself costs the budget and ends, however deep a walk
/// descends: each entry looked at is spent.
#[test]
fn a_resource_tree_listing_itself_costs_the_budget_and_ends() {
    let d = looping(8);
    let window = |off: usize, len: usize| slice_window(&d, off, len);
    let pe = read(&image(0xe0, &[])).unwrap();
    let tree = Tree::new(&window, RvaMap::new(&pe, Reading::Loader), 0, 20);
    // A depth-first walk of the first entry of each directory.
    fn walk(tree: &Tree, at: usize, spent: &mut usize) {
        let Some(dir) = tree.directory_at(at) else {
            return;
        };
        for i in 0..dir.count {
            if !tree.spend() {
                return;
            }
            *spent += 1;
            let Some(entry) = tree.entry(dir, i) else {
                return;
            };
            if let Some(sub) = tree.subdirectory(entry) {
                walk(tree, sub, spent);
            }
        }
    }
    let mut spent = 0;
    walk(&tree, 0, &mut spent);
    assert_eq!(spent, 20, "the budget is all there is");
    assert!(!tree.spend());
}

#[test]
fn a_resource_tree_is_read_entry_by_entry_and_its_data_is_placed_by_the_loader() {
    // The root lists one id entry that is a data entry, which says the data is
    // at RVA 0x1010 and 5 bytes long.
    let mut d = vec![0u8; 0x400];
    d[14..16].copy_from_slice(&1u16.to_le_bytes());
    set32(&mut d, 16, 3);
    set32(&mut d, 20, 0x30);
    set32(&mut d, 0x30, 0x1010);
    set32(&mut d, 0x34, 5);
    let f = image(0xe0, &[(0x400, 0x1000, 0x400, 0)]);
    let window = |off: usize, len: usize| slice_window(&d, off, len);
    let map = RvaMap::new(&Pe::parse(&f).unwrap(), Reading::Loader);
    let tree = Tree::new(&window, map, 0, 10);
    let root = tree.root().unwrap();
    assert_eq!((root.named, root.count), (0, 1));
    let entry = tree.entry(root, 0).unwrap();
    assert_eq!(entry.id, 3);
    assert!(!entry.is_directory());
    assert_eq!(tree.subdirectory(entry), None);
    assert_eq!(
        tree.leaf(entry),
        Some(resources::Leaf {
            offset: 0x10,
            size: 5
        })
    );
    assert_eq!(tree.entry(root, 1000), None, "the object ends first");
}
