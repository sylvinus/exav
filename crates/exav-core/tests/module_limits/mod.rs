//! Files that run into what the `elf`, `pe` and `dotnet` modules of yara-x 1.25
//! give at most (names, symbols, entries, GUIDs), and the conditions that `yr`
//! 1.25.0 holds true for each. `yara_difftest.rs` checks that `yr` still does
//! and that exav holds them too.
#![allow(dead_code)]

pub struct Case {
    pub name: &'static str,
    pub data: Vec<u8>,
    /// The module the conditions are about.
    pub module: &'static str,
    /// Conditions on the module that yara-x holds true for `data`.
    pub holds: Vec<String>,
}

/// A string of `len` bytes of `c`, between quotes.
fn quoted(c: char, len: usize) -> String {
    format!("\"{}\"", c.to_string().repeat(len))
}

fn put(v: &mut [u8], at: usize, bytes: &[u8]) {
    v[at..at + bytes.len()].copy_from_slice(bytes);
}

/// An ELF64 file of the header, `body` at 64 and then the section headers, each
/// `(name, type, offset, size, link)`.
fn elf_with_sections(
    sections: &[(u32, u32, u64, u64, u32)],
    shstrndx: u16,
    body: &[u8],
) -> Vec<u8> {
    let mut data = vec![0u8; 64];
    put(&mut data, 0, b"\x7fELF");
    put(&mut data, 4, &[2, 1, 1]);
    put(&mut data, 16, &3u16.to_le_bytes());
    put(&mut data, 40, &(64 + body.len() as u64).to_le_bytes());
    put(&mut data, 58, &64u16.to_le_bytes());
    put(&mut data, 60, &(sections.len() as u16).to_le_bytes());
    put(&mut data, 62, &shstrndx.to_le_bytes());
    data.extend_from_slice(body);
    for &(name, kind, offset, size, link) in sections {
        let mut header = [0u8; 64];
        put(&mut header, 0, &name.to_le_bytes());
        put(&mut header, 4, &kind.to_le_bytes());
        put(&mut header, 24, &offset.to_le_bytes());
        put(&mut header, 32, &size.to_le_bytes());
        put(&mut header, 40, &link.to_le_bytes());
        data.extend_from_slice(&header);
    }
    data
}

/// A symbol of 24 bytes that names the string at `name`.
fn symbol(name: u32) -> [u8; 24] {
    let mut sym = [0u8; 24];
    sym[0..4].copy_from_slice(&name.to_le_bytes());
    sym
}

/// An ELF64 file of one `PT_DYNAMIC` segment over `entries` entries, none of
/// them the end.
fn elf_with_dynamic(entries: usize) -> Vec<u8> {
    let table = 64 + 56;
    let mut data = vec![0u8; table + entries * 16];
    put(&mut data, 0, b"\x7fELF");
    put(&mut data, 4, &[2, 1, 1]);
    put(&mut data, 16, &3u16.to_le_bytes());
    put(&mut data, 32, &64u64.to_le_bytes());
    put(&mut data, 52, &[64, 0, 56, 0, 1, 0]);
    put(&mut data, 64, &2u32.to_le_bytes());
    put(&mut data, 64 + 8, &(table as u64).to_le_bytes());
    put(&mut data, 64 + 32, &(entries as u64 * 16).to_le_bytes());
    for i in 0..entries {
        data[table + i * 16] = 1;
    }
    data
}

const TINY_PE: &[u8] = include_bytes!("../testdata/tiny_pe32.exe");

/// The PE with its first section named `name`, a symbol table (and so a string
/// table after it) at the end of the file, and `table` as the string table.
fn pe_named(name: &[u8], table: &[u8]) -> Vec<u8> {
    let mut pe = TINY_PE.to_vec();
    put(&mut pe, 0x178, &[0; 8]);
    put(&mut pe, 0x178, name);
    put(&mut pe, 0x8c, &(TINY_PE.len() as u32).to_le_bytes());
    put(&mut pe, 0x90, &0u32.to_le_bytes());
    pe.extend_from_slice(table);
    pe
}

/// A PE32 of one section, a CLI header and metadata with a `#~` stream of no
/// tables and a `#GUID` stream of `guids` GUIDs.
fn assembly_with_guids(guids: u8) -> Vec<u8> {
    let tilde = {
        let mut t = vec![0u8; 24];
        t[4] = 2;
        t[7] = 1;
        t
    };
    let guid_data: Vec<u8> = (1..=guids).flat_map(|i| [i; 16]).collect();
    let streams: [(&[u8], &[u8]); 2] = [(b"#~\0\0", &tilde), (b"#GUID\0\0\0", &guid_data)];
    let headers: usize = streams.iter().map(|(name, _)| 8 + name.len()).sum();
    let first = 32 + headers;
    let mut meta = vec![0u8; first];
    put(&mut meta, 0, b"BSJB");
    put(&mut meta, 4, &[1, 0, 1, 0]);
    put(&mut meta, 12, &12u32.to_le_bytes());
    put(&mut meta, 16, b"v4.0.30319\0\0");
    put(&mut meta, 30, &(streams.len() as u16).to_le_bytes());
    let (mut at, mut p) = (first, 32);
    for (name, data) in streams {
        put(&mut meta, p, &(at as u32).to_le_bytes());
        put(&mut meta, p + 4, &(data.len() as u32).to_le_bytes());
        put(&mut meta, p + 8, name);
        p += 8 + name.len();
        at += data.len().next_multiple_of(4);
    }
    for (_, data) in streams {
        meta.extend_from_slice(data);
        meta.resize(meta.len().next_multiple_of(4), 0);
    }
    let root = 0x100;
    let size = root + meta.len();
    let mut f = vec![0u8; 0x400 + size];
    put(&mut f, 0, b"MZ");
    put(&mut f, 0x3c, &0x40u32.to_le_bytes());
    put(&mut f, 0x40, b"PE\0\0");
    put(&mut f, 0x44, &0x14cu16.to_le_bytes());
    put(&mut f, 0x46, &1u16.to_le_bytes());
    put(&mut f, 0x54, &0xe0u16.to_le_bytes());
    let opt = 0x58;
    put(&mut f, opt, &0x10bu16.to_le_bytes());
    put(&mut f, opt + 32, &0x1000u32.to_le_bytes());
    put(&mut f, opt + 36, &0x200u32.to_le_bytes());
    let image = 0x1000 + size.next_multiple_of(0x1000) as u32;
    put(&mut f, opt + 56, &image.to_le_bytes());
    put(&mut f, opt + 60, &0x200u32.to_le_bytes());
    put(&mut f, opt + 92, &16u32.to_le_bytes());
    // The CLI header is the 14th data directory.
    put(&mut f, opt + 96 + 8 * 14, &0x1000u32.to_le_bytes());
    put(&mut f, opt + 96 + 8 * 14 + 4, &72u32.to_le_bytes());
    let section = opt + 0xe0;
    put(&mut f, section, b".text");
    put(&mut f, section + 8, &(size as u32).to_le_bytes());
    put(&mut f, section + 12, &0x1000u32.to_le_bytes());
    put(&mut f, section + 16, &(size as u32).to_le_bytes());
    put(&mut f, section + 20, &0x400u32.to_le_bytes());
    put(&mut f, 0x400, &72u32.to_le_bytes());
    put(&mut f, 0x400 + 8, &(0x1000 + root as u32).to_le_bytes());
    put(&mut f, 0x400 + 12, &(meta.len() as u32).to_le_bytes());
    put(&mut f, 0x400 + root, &meta);
    f
}

pub fn cases() -> Vec<Case> {
    let mut cases = Vec::new();

    // Names: 2,000 bytes for a section, 6,000 for a symbol, one that is not
    // UTF-8 for both.
    let mut body = vec![0u8];
    body.extend([b'A'; 2000]);
    body.push(0);
    body.extend([b'B'; 6000]);
    body.push(0);
    let (long_symbol, not_utf8) = (2002, body.len() as u32);
    body.extend(b"a\xffb\0");
    let symbols = 64 + body.len() as u64;
    body.extend(symbol(long_symbol));
    body.extend(symbol(not_utf8));
    let sections = [
        (0, 0, 0, 0, 0),
        (1, 3, 64, body.len() as u64, 0),
        (not_utf8, 2, symbols, 48, 1),
    ];
    cases.push(Case {
        name: "long names, one that is not UTF-8",
        data: elf_with_sections(&sections, 1, &body),
        module: "elf",
        holds: vec![
            format!("elf.sections[1].name == {}", quoted('A', 1024)),
            r#"elf.sections[2].name == "a\xef\xbf\xbdb""#.into(),
            format!("elf.symtab[0].name == {}", quoted('B', 4096)),
            r#"elf.symtab[1].name == "a\xef\xbf\xbdb""#.into(),
        ],
    });

    // 200,001 symbols, all of them with the empty name at 0.
    let mut body = vec![0u8];
    for _ in 0..=200_000 {
        body.extend(symbol(0));
    }
    let size = 200_001 * 24;
    let sections = [(0, 0, 0, 0, 0), (0, 3, 64, 1, 0), (0, 2, 65, size, 1)];
    cases.push(Case {
        name: "200,001 symbols",
        data: elf_with_sections(&sections, 1, &body),
        module: "elf",
        holds: vec![
            "elf.symtab_entries == 200000".into(),
            "elf.symtab.len() == 200000".into(),
        ],
    });

    cases.push(Case {
        name: "10,001 entries of the dynamic section",
        data: elf_with_dynamic(10_001),
        module: "elf",
        holds: vec![
            "elf.dynamic_section_entries == 10000".into(),
            "elf.dynamic.len() == 10000".into(),
        ],
    });

    // 40,000 sections that name one string of 1,000 bytes: the names stop once
    // they come to 32 MiB, with the 33,555th.
    let mut body = vec![0u8];
    body.extend([b'C'; 1000]);
    body.push(0);
    let mut sections = vec![(0, 0, 0, 0, 0), (1, 3, 64, body.len() as u64, 0)];
    sections.resize(40_000, (1, 1, 0, 0, 0));
    cases.push(Case {
        name: "names of 32 MiB",
        data: elf_with_sections(&sections, 1, &body),
        module: "elf",
        holds: vec![
            "elf.sections[33555].name == elf.sections[1].name".into(),
            "not defined elf.sections[33556].name".into(),
        ],
    });

    // The name of a section in the string table, 3,000 bytes long.
    let mut table = 3004u32.to_le_bytes().to_vec();
    table.extend([b'n'; 3000]);
    table.push(0);
    cases.push(Case {
        name: "a name of the COFF string table of 3,000 bytes",
        data: pe_named(b"/4", &table),
        module: "pe",
        holds: vec![format!("pe.sections[0].full_name == {}", quoted('n', 1024))],
    });

    for (guids, read) in [(3, 3), (16, 16), (17, 16), (100, 16)] {
        cases.push(Case {
            name: "GUIDs of an assembly",
            data: assembly_with_guids(guids),
            module: "dotnet",
            holds: vec![
                format!("dotnet.number_of_guids == {read}"),
                format!("dotnet.guids[{}] == \"{}\"", read - 1, guid(read as u8)),
            ],
        });
    }
    cases
}

/// The GUID of the stream that is `i` times the byte `i`.
fn guid(i: u8) -> String {
    let b = format!("{i:02x}");
    format!(
        "{}-{}-{}-{}-{}",
        b.repeat(4),
        b.repeat(2),
        b.repeat(2),
        b.repeat(2),
        b.repeat(6)
    )
}
