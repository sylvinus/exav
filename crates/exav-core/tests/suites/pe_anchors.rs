//! Where signatures anchor in a PE and what the `pe` module says of it, for
//! headers that clamscan and yara-x read in ways the rest of the headers
//! checks do not: a section name that starts with `/` and is no number, more
//! than 16 data directories, an optional header magic that is neither of the
//! two, a section table the file cuts, more than 96 sections, section data
//! that does not start at a multiple of the file alignment, two sections that
//! hold one address, an entry point in a section with no raw data, export
//! names past the raw size of their section.
//!
//! Every expectation is what clamscan 1.4.3 (for the signatures) or yara-x
//! 1.23.0 (for the `pe` module) gave on these exact bytes, one signature or
//! one rule at a time. Neither tool runs here.
//!
//! Where clamscan reads no section anchors at all, because the entry point is in
//! a section whose data it does not map, exav keeps its anchors: they can only
//! match what is there. No row here has such a file.

#[cfg(feature = "yara")]
use exav_core::Scanner;
use exav_core::{ScanOptions, Verdict, analyze, loader};

const EP_MARK: [u8; 16] = [
    0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
];
const S1_MARK: [u8; 16] = [
    0x0b, 0xad, 0xf0, 0x0d, 0xfe, 0xed, 0xfa, 0xce, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
];
const A: [u8; 16] = [
    0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0,
];
const B: [u8; 16] = [
    0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0,
];

/// A section as `(name, virtual size, address, raw size, raw pointer,
/// characteristics)`.
type Sec = (&'static [u8], u32, u32, u32, u32, u32);

/// The parameters of a PE32 laid out for these rows.
#[derive(Clone)]
struct Pe {
    lfanew: usize,
    nsec: usize,
    declared: Option<u16>,
    opt_size: usize,
    magic: u16,
    ndirs: u32,
    sections: Option<Vec<Sec>>,
    first_name: Option<&'static [u8]>,
    soh: u32,
    salign: u32,
    falign: u32,
    ep: u32,
    import_dir: bool,
    total: usize,
    cut: Option<usize>,
    text_at: usize,
}

impl Default for Pe {
    fn default() -> Self {
        Pe {
            lfanew: 0x80,
            nsec: 2,
            declared: None,
            opt_size: 0xe0,
            magic: 0x10b,
            ndirs: 16,
            sections: None,
            first_name: None,
            soh: 0x400,
            salign: 0x1000,
            falign: 0x200,
            ep: 0x1010,
            import_dir: true,
            total: 0x900,
            cut: None,
            text_at: 0x400,
        }
    }
}

fn put(v: &mut [u8], at: usize, bytes: &[u8]) {
    v[at..at + bytes.len()].copy_from_slice(bytes);
}

fn put16(v: &mut [u8], at: usize, n: u16) {
    put(v, at, &n.to_le_bytes());
}

fn put32(v: &mut [u8], at: usize, n: u32) {
    put(v, at, &n.to_le_bytes());
}

impl Pe {
    fn build(&self) -> Vec<u8> {
        let mut f = vec![0u8; self.total];
        put(&mut f, 0, b"MZ");
        put32(&mut f, 0x3c, self.lfanew as u32);
        let p = self.lfanew;
        put(&mut f, p, b"PE\0\0");
        put16(&mut f, p + 4, 0x14c);
        put16(&mut f, p + 6, self.declared.unwrap_or(self.nsec as u16));
        put16(&mut f, p + 20, self.opt_size as u16);
        put16(&mut f, p + 22, 0x0102);
        let o = p + 24;
        put16(&mut f, o, self.magic);
        put32(&mut f, o + 16, self.ep);
        let d0 = if self.magic == 0x20b {
            put(&mut f, o + 24, &0x1_4000_0000u64.to_le_bytes());
            put32(&mut f, o + 108, self.ndirs);
            o + 112
        } else {
            put32(&mut f, o + 28, 0x40_0000);
            put32(&mut f, o + 92, self.ndirs);
            o + 96
        };
        put32(&mut f, o + 32, self.salign);
        put32(&mut f, o + 36, self.falign);
        put32(&mut f, o + 56, 0x3000);
        put32(&mut f, o + 60, self.soh);
        // The import table, the resources and the TLS directory.
        let mut dirs = vec![(1usize, 0x2000u32, 40u32), (2, 0x2100, 0x20)];
        dirs.push((9, 0x2200, 0x18));
        if !self.import_dir {
            dirs.remove(0);
        }
        for (i, address, size) in dirs {
            let at = d0 + i * 8;
            let inside = at + 8 <= o + self.opt_size && at + 8 <= f.len();
            if i < self.ndirs.min(16) as usize && inside {
                put32(&mut f, at, address);
                put32(&mut f, at + 4, size);
            }
        }
        let t = self.text_at;
        let table = o + self.opt_size;
        let (text, data) = (t as u32, (t + 0x200) as u32);
        let template: Vec<Sec> = self.sections.clone().unwrap_or_else(|| {
            let (text, data) = (text, data);
            vec![
                (b".text", 0x1000, 0x1000, 0x200, text, 0x6000_0020),
                (b".data", 0x1000, 0x2000, 0x200, data, 0xc000_0040),
            ]
        });
        for (i, &(name, vsize, address, raw_size, raw_pointer, chars)) in
            template.iter().take(self.nsec).enumerate()
        {
            let at = table + 40 * i;
            let name = if i == 0 {
                self.first_name.unwrap_or(name)
            } else {
                name
            };
            let mut n = [0u8; 8];
            n[..name.len().min(8)].copy_from_slice(&name[..name.len().min(8)]);
            put(&mut f, at, &n);
            put32(&mut f, at + 8, vsize);
            put32(&mut f, at + 12, address);
            put32(&mut f, at + 16, raw_size);
            put32(&mut f, at + 20, raw_pointer);
            put32(&mut f, at + 36, chars);
        }
        // Sections past the template: empty, one page each.
        for i in template.len()..self.nsec {
            let at = table + 40 * i;
            if at + 40 > f.len() {
                break;
            }
            let name = format!("x{i}");
            put(&mut f, at, name.as_bytes());
            put32(&mut f, at + 8, 0x1000);
            put32(&mut f, at + 12, 0x1000 * (i as u32 + 1));
            put32(&mut f, at + 36, 0x4000_0040);
        }
        put(&mut f, t + 0x10, &EP_MARK);
        // An import table of one function, `kernel32.dll!ExitProcess`, where
        // the data directory says, and the second mark.
        let d = t + 0x200;
        put32(&mut f, d, 0x2080);
        put32(&mut f, d + 12, 0x20a0);
        put32(&mut f, d + 16, 0x2080);
        put32(&mut f, d + 0x80, 0x20c0);
        put(&mut f, d + 0xa0, b"kernel32.dll\0");
        put16(&mut f, d + 0xc0, 1);
        put(&mut f, d + 0xc2, b"ExitProcess\0");
        put(&mut f, d + 0x100, &S1_MARK);
        if let Some(cut) = self.cut {
            f.truncate(cut);
        }
        f
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The names among `lines` (`name`, `offset`, bytes) of the signatures that
/// fire on `file`, one signature to a database (a scan stops at the first).
fn fired(file: &[u8], lines: &[(&str, &str, &[u8])]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, offset, bytes) in lines {
        let mut b = loader::Builder::new();
        let line = format!("{name}:1:{offset}:{}\n", hex(bytes));
        b.add_named_bytes("t.ndb", line.as_bytes(), true);
        let db = b.build().expect("build database");
        let verdict = analyze(&db, file, &ScanOptions::default()).verdict;
        if matches!(verdict, Verdict::Infected { .. }) {
            found.push((*name).to_string());
        }
    }
    found
}

/// The signatures of the rows whose file is an ordinary one with the two
/// marks.
fn marked(file: &[u8]) -> Vec<String> {
    fired(
        file,
        &[
            ("Any", "*", &EP_MARK),
            ("EP", "EP+0", &EP_MARK),
            ("S0_16", "S0+16", &EP_MARK),
            ("S1_256", "S1+256", &S1_MARK),
            ("SL_256", "SL+256", &S1_MARK),
        ],
    )
}

const ALL_MARKS: [&str; 5] = ["Any", "EP", "S0_16", "S1_256", "SL_256"];

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

#[cfg(feature = "yara")]
fn yara(rule: &str) -> Scanner {
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.yar", rule.as_bytes(), false);
    l.build().expect("build database")
}

/// Whether the YARA condition `cond` holds of `file`, with the `pe` module
/// imported.
#[cfg(feature = "yara")]
fn holds(file: &[u8], cond: &str) -> bool {
    let db = yara(&format!("import \"pe\" rule r {{ condition: {cond} }}"));
    let verdict = analyze(&db, file, &ScanOptions::default()).verdict;
    matches!(verdict, Verdict::Infected { signature, .. } if signature == "YARA.r")
}

const KERNEL32_EXITPROCESS: &str = "f9ade0aa18f660a34a4fa23392e21838";

/// The `pe` module values of the ordinary file, and of those that differ from
/// it only in what the row is about.
#[cfg(feature = "yara")]
fn assert_ordinary_module_values(file: &[u8], magic: u32) {
    assert!(holds(file, "pe.is_pe"));
    let sections = "pe.number_of_sections == 2 and pe.entry_point == 1040";
    let cond = format!("{sections} and pe.opthdr_magic == {magic}");
    assert!(holds(file, &cond));
    assert!(holds(file, "pe.number_of_imports == 1"));
    let imphash = format!("pe.imphash() == \"{KERNEL32_EXITPROCESS}\"");
    assert!(holds(file, &imphash));
}

#[cfg(feature = "yara")]
#[test]
fn the_ordinary_file_is_the_control() {
    let f = Pe::default().build();
    assert_eq!(marked(&f), names(&ALL_MARKS));
    assert_ordinary_module_values(&f, 267);
}

/// A section name that starts with `/` and is not a number does not make the
/// headers unreadable: clamscan anchors on the sections and yara-x lists them.
#[cfg(feature = "yara")]
#[test]
fn a_section_name_that_is_no_long_name_is_read() {
    for name in [&b"/zz"[..], b"/999999", b"/4"] {
        let pe = Pe {
            first_name: Some(name),
            ..Pe::default()
        };
        let f = pe.build();
        assert_eq!(marked(&f), names(&ALL_MARKS), "{name:?}");
        assert_ordinary_module_values(&f, 267);
    }
}

/// More than 16 data directories: 16 are read, the count is the file's.
#[cfg(feature = "yara")]
#[test]
fn a_directory_count_beyond_16_is_read_as_16() {
    for ndirs in [17, 32, 256, u32::MAX] {
        let f = Pe {
            ndirs,
            ..Pe::default()
        }
        .build();
        assert_eq!(marked(&f), names(&ALL_MARKS), "{ndirs}");
        assert_ordinary_module_values(&f, 267);
    }
}

/// An optional header magic that is neither of the two is laid out as a PE32
/// and reported as it is.
#[cfg(feature = "yara")]
#[test]
fn another_magic_is_read_as_pe32() {
    let f = Pe {
        magic: 0x107,
        ..Pe::default()
    }
    .build();
    assert_eq!(marked(&f), names(&ALL_MARKS));
    assert_ordinary_module_values(&f, 263);
}

/// A section table that the end of the file cuts: yara-x reads the sections
/// that are whole, and the module has them. (clamscan reads no PE.)
#[cfg(feature = "yara")]
#[test]
fn a_section_table_cut_by_the_end_of_the_file_is_partial_for_the_module() {
    let table = 0x80 + 24 + 0xe0;
    for (what, cut) in [("after the first", 40), ("in the second", 60)] {
        let cut = table + cut;
        let f = Pe {
            cut: Some(cut),
            ..Pe::default()
        }
        .build();
        for cond in [
            "pe.is_pe",
            "pe.number_of_sections == 1",
            "pe.sections[0].name == \".text\"",
            "pe.entry_point == 1040",
            "pe.number_of_imports == 0",
            "pe.imphash() == \"d41d8cd98f00b204e9800998ecf8427e\"",
        ] {
            assert!(holds(&f, cond), "{what}: {cond}");
        }
    }
    // A count of 200 sections in a file that holds the table of two and then
    // data: the sections are the headers' worth of whole records there are.
    let f = Pe {
        declared: Some(200),
        ..Pe::default()
    }
    .build();
    let cond = "pe.is_pe and pe.number_of_sections == 48 and pe.entry_point == 1040";
    assert!(holds(&f, cond));
}

/// A section table of more than 96 sections: yara-x reads the first 96.
#[cfg(feature = "yara")]
#[test]
fn the_module_reads_the_first_96_sections() {
    // `n` sections of one page each after the first, which holds the entry
    // point, and whose data starts after the table.
    let many = |n: usize| {
        let table = 0x80 + 24 + 0xe0;
        let at = (table + 40 * n + 0x1ff) & !0x1ff;
        let first: Sec = (b".text", 0x200, at as u32, 0x200, at as u32, 0x6000_0020);
        let mut sections = vec![first];
        for i in 1..n {
            let address = (at + 0x200 * i) as u32;
            sections.push((b"s", 0x200, address, 0, at as u32, 0x4000_0040));
        }
        Pe {
            nsec: n,
            sections: Some(sections),
            ep: at as u32 + 0x10,
            salign: 0x200,
            soh: at as u32,
            text_at: at,
            total: at + 0x800,
            import_dir: false,
            ..Pe::default()
        }
        .build()
    };
    for (n, parsed) in [(95, 95), (96, 96), (97, 96), (120, 96)] {
        let f = many(n);
        assert!(holds(&f, "pe.is_pe"), "{n}");
        let cond = format!("pe.number_of_sections == {parsed}");
        assert!(holds(&f, &cond), "{n}");
    }
}

// ---- where a section's data starts, and which section holds an address -----

/// A section as `(virtual size, address, raw size, raw pointer)`.
type Place = (u32, u32, u32, u32);

/// The file of a row: sections, the entry point, `A` and `B` where the row puts
/// them, the rest zeros. `align` is the file alignment.
fn layout(sections: &[Place], ep: u32, marks: &[(usize, [u8; 16])], align: u32) -> Vec<u8> {
    let kinds = [(&b".text"[..], 0x6000_0020u32), (b".data", 0xc000_0040)];
    let sections: Vec<Sec> = sections
        .iter()
        .zip(kinds)
        .map(|(&(vsize, address, raw, pointer), (name, chars))| {
            (name, vsize, address, raw, pointer, chars)
        })
        .collect();
    let mut f = Pe {
        sections: Some(sections),
        ep,
        falign: align,
        total: 0x1400,
        import_dir: false,
        ..Pe::default()
    }
    .build();
    f[0x400..0x1400].fill(0);
    for (at, mark) in marks {
        put(&mut f, *at, mark);
    }
    f
}

/// The signatures of the rows whose marks are `A` and `B`: `A` and `B` at the
/// entry point and at 16 bytes into the first section.
fn anchored(file: &[u8]) -> Vec<String> {
    fired(
        file,
        &[
            ("EPa", "EP+0", &A),
            ("EPb", "EP+0", &B),
            ("S0a", "S0+16", &A),
            ("S0b", "S0+16", &B),
        ],
    )
}

/// The two sections of the rows: the first of the given pointer, raw size and
/// virtual size, then a `.data` that is aligned.
fn std_sections(pointer: u32, raw: u32, vsize: u32) -> [Place; 2] {
    let first = (vsize, 0x1000, raw, pointer);
    [first, (0x1000, 0x2000, 0x200, 0x800)]
}

/// Where the data of a section starts when its pointer is not a multiple of
/// the file alignment: clamscan rounds it down (`pe::data_start`: to the
/// alignment up to 0x400, else to 0x200), on the entry point and on `Sn`.
#[test]
fn a_section_pointer_that_is_not_aligned_is_rounded_down() {
    // (pointer, file alignment, where `A` is, where `B` is, anchors). The
    // entry point is 16 bytes into the data, which starts at the rounded
    // pointer: `B` is there, and `A` is 16 bytes into the pointer as it is.
    let rows: [(u32, u32, usize, usize, &[&str]); 6] = [
        (0x400, 0x200, 0x410, 0x0, &["EPa", "S0a"]),
        (0x410, 0x200, 0x420, 0x410, &["EPb", "S0b"]),
        (0x5ff, 0x200, 0x60f, 0x410, &["EPb", "S0b"]),
        (0x4f0, 0x100, 0x500, 0x410, &["EPb", "S0b"]),
        (0x4f0, 0x1000, 0x500, 0x410, &["EPb", "S0b"]),
        (0x380, 0x80, 0x390, 0x210, &["EPa", "S0a"]),
    ];
    for (pointer, align, a, b, want) in rows {
        let mut marks = vec![(a, A)];
        if b != 0 {
            marks.push((b, B));
        }
        let f = layout(&std_sections(pointer, 0x200, 0x1000), 0x1010, &marks, align);
        let what = format!("pointer {pointer:#x}, file alignment {align:#x}");
        assert_eq!(anchored(&f), names(want), "{what}");
    }
    // A section alone, at 0x880.
    let marks = [(0x890, A), (0x810, B)];
    let f = layout(&[(0x1000, 0x1000, 0x200, 0x880)], 0x1010, &marks, 0x200);
    assert_eq!(anchored(&f), names(&["EPb", "S0b"]));
}

/// Of two sections that hold the entry point, the last holds it. One with no
/// raw data holds nothing.
#[test]
fn the_last_section_that_holds_the_entry_point_holds_it_and_one_with_no_raw_data_none() {
    let marks = [(0x410, A), (0x810, B)];
    let (first, second) = (
        (0x1000, 0x1000, 0x200, 0x400),
        (0x1000, 0x1000, 0x200, 0x800),
    );
    let f = layout(&[first, second], 0x1010, &marks, 0x200);
    assert_eq!(anchored(&f), names(&["EPb", "S0a"]));
    let rawless = [(0x1000, 0x1000, 0, 0x400), (0x1000, 0x2000, 0x200, 0x800)];
    let f = layout(&rawless, 0x1010, &marks, 0x200);
    // clamscan reads no anchor at all in this file, because its entry point is
    // not in the data of a section; the section anchors stay here.
    assert_eq!(anchored(&f), names(&["S0a"]));
}

/// An entry point past the raw size of its section and inside the virtual
/// size, or at the last byte of the data, is mapped as before.
#[test]
fn an_entry_point_inside_the_virtual_size_but_past_the_raw_size_is_mapped() {
    // (what, raw size, virtual size, entry point, where `A` is)
    let rows: [(&str, u32, u32, u32, usize); 5] = [
        ("past the raw size", 0x100, 0x1000, 0x1180, 0x580),
        ("at the end of the raw size", 0x100, 0x1000, 0x1100, 0x500),
        ("the last byte", 0x100, 0x1000, 0x10ff, 0x4ff),
        ("virtual size smaller", 0x200, 0x100, 0x1180, 0x580),
        ("no virtual size", 0x200, 0, 0x1010, 0x410),
    ];
    for (what, raw, vsize, ep, at) in rows {
        let f = layout(&std_sections(0x400, raw, vsize), ep, &[(at, A)], 0x200);
        assert!(anchored(&f).contains(&"EPa".to_string()), "{what}");
    }
}

// ---- exports -----------------------------------------------------------------

/// Where the export directory of a row is: the section whose data starts at
/// `pointer`, and where its data is written in the file, with the section's file
/// alignment, the directory's address, and the section's virtual and raw sizes.
struct Exports {
    pointer: u32,
    put_at: usize,
    falign: u32,
    directory: u32,
    vsize: u32,
    raw: u32,
}

impl Exports {
    /// A PE32 whose export directory, of two functions `ExpA` and `ExpB`, is
    /// there.
    fn build(&self) -> Vec<u8> {
        let sections: Vec<Sec> = vec![
            (b".text", 0x1000, 0x1000, 0x200, 0x400, 0x6000_0020),
            (
                b".data",
                self.vsize,
                0x2000,
                self.raw,
                self.pointer,
                0xc000_0040,
            ),
        ];
        let mut f = Pe {
            sections: Some(sections),
            falign: self.falign,
            total: 0x1400,
            import_dir: false,
            ..Pe::default()
        }
        .build();
        f[0x600..0x1400].fill(0);
        let o = 0x80 + 24;
        put32(&mut f, o + 96, self.directory);
        put32(&mut f, o + 100, 0x90);
        let (rva, base) = (self.directory, self.put_at);
        for (at, value) in [
            (12, rva + 0x80),
            (16, 1),
            (20, 2),
            (24, 2),
            (28, rva + 0x40),
            (32, rva + 0x50),
            (36, rva + 0x58),
            (0x40, 0x1010),
            (0x44, 0x1020),
            (0x50, rva + 0x60),
            (0x54, rva + 0x70),
        ] {
            put32(&mut f, base + at, value);
        }
        put16(&mut f, base + 0x58, 0);
        put16(&mut f, base + 0x5a, 1);
        put(&mut f, base + 0x60, b"ExpA\0");
        put(&mut f, base + 0x70, b"ExpB\0");
        put(&mut f, base + 0x80, b"x.dll\0\0\0");
        f
    }
}

/// What the module says of the exports: the count is 2, `ExpA` is there by name,
/// and the ordinal 2 is.
#[cfg(feature = "yara")]
fn exported(f: &[u8]) -> (bool, bool, bool) {
    (
        holds(f, "pe.number_of_exports == 2"),
        holds(f, "pe.exports(\"ExpA\")"),
        holds(f, "pe.exports(2)"),
    )
}

/// The export table is read where yara-x maps it: the pointer of the data as
/// yara-x rounds it, and an address past the raw size of its section is not in
/// the file.
#[cfg(feature = "yara")]
#[test]
fn the_export_names_are_mapped_as_yarax_maps_them() {
    let all = (true, true, true);
    let none = (false, false, false);
    let aligned = Exports {
        pointer: 0x600,
        put_at: 0x600,
        falign: 0x200,
        directory: 0x2000,
        vsize: 0x1000,
        raw: 0x400,
    };
    let rows = [
        ("aligned", Exports { ..aligned }, all),
        (
            "directory inside the section",
            Exports {
                put_at: 0x700,
                directory: 0x2100,
                ..aligned
            },
            all,
        ),
        (
            "pointer 0x610, data rounded",
            Exports {
                pointer: 0x610,
                ..aligned
            },
            all,
        ),
        (
            "pointer 0x7ff, data rounded",
            Exports {
                pointer: 0x7ff,
                ..aligned
            },
            all,
        ),
        (
            "alignment 0x1000",
            Exports {
                pointer: 0x610,
                falign: 0x1000,
                ..aligned
            },
            all,
        ),
        (
            "alignment 0x100",
            Exports {
                pointer: 0x6f0,
                falign: 0x100,
                ..aligned
            },
            all,
        ),
        (
            "no virtual size",
            Exports {
                vsize: 0,
                ..aligned
            },
            all,
        ),
        // The data is where the pointer says, not where it is rounded to.
        (
            "data at pointer 0x610",
            Exports {
                pointer: 0x610,
                put_at: 0x610,
                ..aligned
            },
            none,
        ),
        (
            "data at pointer 0x7ff",
            Exports {
                pointer: 0x7ff,
                put_at: 0x7ff,
                ..aligned
            },
            none,
        ),
        // The names are past the raw size of the section, and the table of
        // addresses before it: the ordinal is listed, the name is not.
        (
            "names past the raw size",
            Exports {
                raw: 0x60,
                ..aligned
            },
            (true, false, true),
        ),
    ];
    for (what, exports, want) in rows {
        assert_eq!(exported(&exports.build()), want, "{what}");
    }
}
