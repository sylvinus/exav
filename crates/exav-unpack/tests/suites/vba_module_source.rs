//! The VBA macro SOURCE must reach the `vba_project` artifact, not merely a
//! header block describing that a module exists.
//!
//! Every other macro fixture in the tree stops at record 0x0019 (MODULENAME), so
//! `build_artifacts` is exercised only down the path where it finds a module and
//! finds no source for it. The branch this file covers is the one that carries
//! the payload: locating the module's own stream, skipping its performance cache,
//! and decompressing the MS-OVBA container holding the code.
//!
//! That decompressed text is what `Target:2` `Doc.*` signatures match against. A
//! regression in it is silent in the worst way: the artifact is still emitted
//! and the ContainsMacros heuristic still fires, while every macro-content
//! signature quietly matches nothing.

use exav_unpack::{Budget, Format, Limits, extract};
use std::io::Write;

/// An MS-OVBA CompressedContainer holding `payload` in one UNCOMPRESSED chunk.
///
/// [MS-OVBA] 2.4.1: a 0x01 signature byte, then chunks. The chunk header is a
/// u16: bit 15 the compressed flag, bits 14..12 the chunk signature 0b011, bits
/// 11..0 the size minus one. An uncompressed chunk is as legal as a compressed
/// one and needs no compressor to produce, which is the only reason this fixture
/// is writable by hand.
fn ovba_container(payload: &[u8]) -> Vec<u8> {
    assert!(
        !payload.is_empty() && payload.len() <= 4096,
        "one raw chunk holds 1..=4096 bytes; got {}",
        payload.len()
    );
    let mut v = vec![0x01u8];
    let header: u16 = (0b011 << 12) | (payload.len() as u16 - 1);
    v.extend_from_slice(&header.to_le_bytes());
    v.extend_from_slice(payload);
    v
}

/// A `dir` record: u16 id, u32 size, body.
fn record(id: u16, body: &[u8]) -> Vec<u8> {
    let mut v = id.to_le_bytes().to_vec();
    v.extend_from_slice(&(body.len() as u32).to_le_bytes());
    v.extend_from_slice(body);
    v
}

/// MODULESTREAMNAME (0x001A) is not a plain sized record: the size covers only
/// the MBCS name, and a reserved u16 plus a length-prefixed UTF-16 copy follow
/// it. Getting this wrong desynchronises every later record, so it is built
/// explicitly rather than through `record`.
fn module_stream_name(name: &str) -> Vec<u8> {
    let mut v = 0x001Au16.to_le_bytes().to_vec();
    v.extend_from_slice(&(name.len() as u32).to_le_bytes());
    v.extend_from_slice(name.as_bytes());
    v.extend_from_slice(&0x0032u16.to_le_bytes()); // Reserved
    let utf16: Vec<u8> = name.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    v.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
    v.extend_from_slice(&utf16);
    v
}

/// A compound file carrying one complete VBA module: the `dir` stream describing
/// it and the module stream holding the code.
fn ole_with_a_real_module(source: &str, text_offset: usize) -> Vec<u8> {
    ole_with_a_real_module_beside(source, text_offset, &[])
}

/// The same, with one-byte `siblings` streams at the root.
fn ole_with_a_real_module_beside(source: &str, text_offset: usize, siblings: &[&str]) -> Vec<u8> {
    let mut dir = Vec::new();
    dir.extend_from_slice(&record(0x0004, b"VBAProject")); // PROJECTNAME
    dir.extend_from_slice(&record(0x0019, b"Module1")); // MODULENAME
    dir.extend_from_slice(&module_stream_name("Module1"));
    dir.extend_from_slice(&record(0x0031, &(text_offset as u32).to_le_bytes())); // MODULEOFFSET
    dir.extend_from_slice(&record(0x002B, &[])); // module terminator

    // The module stream opens with a performance cache the offset skips over.
    // Filling it with bytes that look nothing like the source keeps the
    // assertion honest: if the offset were ignored, this is what would land in
    // the artifact instead.
    let mut module = vec![0xCCu8; text_offset];
    module.extend_from_slice(&ovba_container(source.as_bytes()));

    let cursor = std::io::Cursor::new(Vec::<u8>::new());
    let mut cf = cfb::CompoundFile::create(cursor).expect("create cfb");
    for path in siblings {
        cf.create_stream(path).unwrap().write_all(b"x").unwrap();
    }
    cf.create_storage("/VBA").expect("create /VBA");
    {
        let mut s = cf.create_stream("/VBA/dir").expect("create dir");
        s.write_all(&ovba_container(&dir)).expect("write dir");
        s.flush().expect("flush dir");
    }
    {
        let mut s = cf.create_stream("/VBA/Module1").expect("create module");
        s.write_all(&module).expect("write module");
        s.flush().expect("flush module");
    }
    cf.flush().expect("flush cfb");
    cf.into_inner().into_inner()
}

fn artifact<'a>(entries: &'a [exav_unpack::Entry], name: &str) -> &'a exav_unpack::Entry {
    entries.iter().find(|e| e.name == name).unwrap_or_else(|| {
        panic!(
            "no `{name}` artifact; got {:?}",
            entries.iter().map(|e| &e.name).collect::<Vec<_>>()
        )
    })
}

#[test]
fn the_macro_source_reaches_the_vba_project_artifact() {
    const SOURCE: &str = "Attribute VB_Name = \"Module1\"\r\n\
                          Sub AutoOpen()\r\n\
                            Shell \"cmd.exe /c calc.exe\", vbHide\r\n\
                          End Sub\r\n";
    let blob = ole_with_a_real_module(SOURCE, 0x2A);
    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Ole, &blob, &mut budget).expect("extract OLE");

    // The raw artifact preserves original case, so the source is compared against
    // it verbatim; the REM dump lowercases code and is checked separately below.
    let raw = String::from_utf8_lossy(&artifact(&entries, "vba_project_raw").data).into_owned();
    assert!(
        raw.contains("Shell") && raw.contains("calc.exe"),
        "the module's decompressed source must be present in vba_project_raw, got:\n{raw}"
    );
    assert!(
        !raw.contains('\u{FFFD}') && !raw.contains("\u{00CC}"),
        "the performance-cache filler before MODULEOFFSET leaked into the artifact:\n{raw}"
    );

    let dump = String::from_utf8_lossy(&artifact(&entries, "vba_project").data).into_owned();
    assert!(
        dump.contains("MODULESTREAMNAME: Module1"),
        "the REM dump must name the module stream it read, got:\n{dump}"
    );
    assert!(
        dump.to_ascii_lowercase().contains("calc.exe"),
        "the REM dump must carry the module source, got:\n{dump}"
    );
}

/// A compound file the strict reader refuses, two siblings' names swapped so
/// the directory is out of order, is read by the lenient one, and its VBA
/// project is still assembled from the `VBA` storage it finds there.
#[test]
fn the_macro_source_is_assembled_through_the_lenient_reader() {
    const SOURCE: &str =
        "Attribute VB_Name = \"Module1\"\r\nSub AutoOpen()\r\n  Shell \"calc.exe\"\r\nEnd Sub\r\n";
    let mut blob = ole_with_a_real_module_beside(SOURCE, 0x10, &["/aaaa", "/bbbb"]);
    let utf16 = |s: &str| {
        s.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>()
    };
    let (a, b) = (utf16("aaaa"), utf16("bbbb"));
    let at = |n: &[u8], blob: &[u8]| blob.windows(n.len()).position(|w| w == n).unwrap();
    let (pa, pb) = (at(&a, &blob), at(&b, &blob));
    blob[pa..pa + 8].copy_from_slice(&b);
    blob[pb..pb + 8].copy_from_slice(&a);
    assert!(
        cfb::CompoundFile::open(std::io::Cursor::new(blob.clone())).is_err(),
        "the strict reader still opens it"
    );
    let entries = extract(Format::Ole, &blob, &mut Budget::new(Limits::default())).unwrap();
    let raw = String::from_utf8_lossy(&artifact(&entries, "vba_project_raw").data).into_owned();
    assert!(raw.contains("calc.exe"), "got:\n{raw}");
}

#[test]
fn a_module_whose_stream_is_absent_still_yields_a_project() {
    // The counterweight: the `dir` stream promises a module that is not there.
    // exav must still report the project rather than dropping it: a document
    // that declares macros is worth reporting even when the code is missing.
    let mut dir = Vec::new();
    dir.extend_from_slice(&record(0x0019, b"Ghost"));
    dir.extend_from_slice(&module_stream_name("Ghost"));
    dir.extend_from_slice(&record(0x0031, &0u32.to_le_bytes()));
    dir.extend_from_slice(&record(0x002B, &[]));

    let cursor = std::io::Cursor::new(Vec::<u8>::new());
    let mut cf = cfb::CompoundFile::create(cursor).expect("create cfb");
    cf.create_storage("/VBA").expect("create /VBA");
    {
        let mut s = cf.create_stream("/VBA/dir").expect("create dir");
        s.write_all(&ovba_container(&dir)).expect("write dir");
        s.flush().expect("flush dir");
    }
    cf.flush().expect("flush cfb");
    let blob = cf.into_inner().into_inner();

    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Ole, &blob, &mut budget).expect("extract OLE");
    let dump = String::from_utf8_lossy(&artifact(&entries, "vba_project").data).into_owned();
    assert!(
        dump.contains("MODULENAME: Ghost"),
        "a module with no stream must still be described, got:\n{dump}"
    );
}

/// An `Ole10Native` stream carries an embedded-object header before the payload,
/// so the file dropped into the document starts partway in. Nothing looked past
/// that header and the sniffer only inspects offset 0, which made every embedded
/// executable or compound file invisible.
/// A compound file of the streams `(path, bytes)`, all but the first component
/// being in a `VBA` storage.
fn compound(streams: &[(&str, &[u8])]) -> Vec<u8> {
    let cursor = std::io::Cursor::new(Vec::<u8>::new());
    let mut cf = cfb::CompoundFile::create(cursor).expect("create cfb");
    cf.create_storage("/VBA").expect("create /VBA");
    for (path, bytes) in streams {
        let mut s = cf.create_stream(path).expect("create stream");
        s.write_all(bytes).expect("write stream");
        s.flush().expect("flush stream");
    }
    cf.flush().expect("flush cfb");
    cf.into_inner().into_inner()
}

/// The `dir` records of `modules` modules, all in the stream `stream` at the
/// offsets `offset` gives.
fn dir_of(stream: &str, modules: usize, offset: impl Fn(usize) -> u32) -> Vec<u8> {
    let mut dir = record(0x000F, &(modules as u16).to_le_bytes());
    for i in 0..modules {
        dir.extend_from_slice(&record(0x0019, b"M"));
        dir.extend_from_slice(&module_stream_name(stream));
        dir.extend_from_slice(&record(0x0031, &offset(i).to_le_bytes()));
        dir.extend_from_slice(&record(0x002B, &[]));
    }
    // As many uncompressed chunks as it takes.
    let mut container = vec![0x01u8];
    for chunk in dir.chunks(4096) {
        container.extend_from_slice(&ovba_container(chunk)[1..]);
    }
    container
}

/// A project to read: what is wrong with it, and its streams.
type Case<'a> = (&'a str, Vec<(&'a str, &'a [u8])>);

/// A project whose `dir` stream is missing or damaged, or does not lead to the
/// source, is said, and the source is still found by what it begins with.
#[test]
fn a_module_that_cannot_be_decompressed_is_said_and_found() {
    const SOURCE: &[u8] =
        b"Attribute VB_Name = \"M\"\r\nSub AutoOpen()\r\n  Shell \"calc.exe\"\r\nEnd Sub\r\n";
    let module = [&[0xCCu8; 8][..], &ovba_container(SOURCE)].concat();
    let dir = dir_of("Module1", 1, |_| 8);
    let off = dir_of("Module1", 1, |_| 7);
    let name = dir_of("Nope", 1, |_| 8);
    // A container that decompresses, but is not where the source is.
    let cache = [&ovba_container(b"cache")[..], &ovba_container(SOURCE)].concat();
    let decoy = dir_of("Module1", 1, |_| 0);
    let cases: [Case; 6] = [
        ("no dir", vec![("/VBA/Module1", &module)]),
        (
            "a dir that is not one",
            vec![("/VBA/dir", b"garbage"), ("/VBA/Module1", &module)],
        ),
        (
            "a dir that lists nothing",
            vec![("/VBA/dir", &[1u8]), ("/VBA/Module1", &module)],
        ),
        (
            "a wrong offset",
            vec![("/VBA/dir", &off), ("/VBA/Module1", &module)],
        ),
        (
            "a stream that is not there",
            vec![("/VBA/dir", &name), ("/VBA/Module1", &module)],
        ),
        (
            "an offset into another container",
            vec![("/VBA/dir", &decoy), ("/VBA/Module1", &cache)],
        ),
    ];
    for (label, streams) in cases {
        let blob = compound(&streams);
        let entries = extract(Format::Ole, &blob, &mut Budget::new(Limits::default())).unwrap();
        let raw = String::from_utf8_lossy(&artifact(&entries, "vba_project_raw").data).into_owned();
        assert!(raw.contains("calc.exe"), "{label}: {raw}");
        assert!(
            artifact(&entries, "vba_module").unsupported.is_some(),
            "{label}"
        );
    }
    // A sound project says nothing.
    let blob = compound(&[("/VBA/dir", &dir), ("/VBA/Module1", &module)]);
    let entries = extract(Format::Ole, &blob, &mut Budget::new(Limits::default())).unwrap();
    assert!(
        entries.iter().all(|e| e.unsupported.is_none()),
        "{:?}",
        entries.iter().map(|e| &e.name).collect::<Vec<_>>()
    );
}

/// A module whose stream has a name past ASCII is found by the UTF-16 copy of
/// it, the code page one not being read as the compound file spells it.
#[test]
fn a_module_stream_with_a_name_past_ascii_is_found() {
    const SOURCE: &[u8] = b"Attribute VB_Name = \"M\"\r\nShell \"calc.exe\"\r\n";
    let mut dir = record(0x0019, b"M");
    // MODULESTREAMNAME with a code page name of one byte, 0x99.
    dir.extend_from_slice(&record(0x001A, &[0x99]));
    dir.extend_from_slice(&0x0032u16.to_le_bytes());
    let utf16: Vec<u8> = "\u{2122}"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    dir.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
    dir.extend_from_slice(&utf16);
    dir.extend_from_slice(&record(0x0031, &0u32.to_le_bytes()));
    dir.extend_from_slice(&record(0x002B, &[]));
    let blob = compound(&[
        ("/VBA/dir", &ovba_container(&dir)),
        ("/VBA/\u{2122}", &ovba_container(SOURCE)),
    ]);
    let entries = extract(Format::Ole, &blob, &mut Budget::new(Limits::default())).unwrap();
    assert!(
        entries.iter().all(|e| e.unsupported.is_none()),
        "{:?}",
        entries.iter().map(|e| &e.name).collect::<Vec<_>>()
    );
    let raw = String::from_utf8_lossy(&artifact(&entries, "vba_project_raw").data).into_owned();
    assert!(raw.contains("calc.exe"), "{raw}");
}

/// Each stream and offset is decompressed once, however many modules name it,
/// and what is decompressed is charged to the scan.
#[test]
fn the_work_of_a_vba_project_is_bounded_and_charged() {
    // Chunks that decode to nothing, after a source that does.
    let mut module = ovba_container(b"Attribute VB_Name = \"M\"");
    for _ in 0..20_000 {
        module.extend_from_slice(&[0x00, 0xB0, 0x00]);
    }
    let same = dir_of("Module1", 4_000, |_| 0);
    let blob = compound(&[("/VBA/dir", &same), ("/VBA/Module1", &module)]);
    let mut limits = Limits::default();
    // Room for the streams and their listing, not for 4,000 readings of one.
    limits.max_scanned_bytes = 4 << 20;
    let entries = extract(Format::Ole, &blob, &mut Budget::new(limits.clone())).unwrap();
    let raw = artifact(&entries, "vba_project_raw");
    assert_eq!(raw.data, b"Attribute VB_Name = \"M\"\n");
    assert!(entries.iter().all(|e| e.unsupported.is_none()));
    // One reading of it is charged too: the stream is, and then its container.
    let one = dir_of("Module1", 1, |_| 0);
    let blob = compound(&[("/VBA/dir", &one), ("/VBA/Module1", &module)]);
    limits.max_scanned_bytes = module.len() as u64 * 3 / 2;
    let end = extract(Format::Ole, &blob, &mut Budget::new(limits));
    assert!(
        end.as_ref()
            .is_err_and(|e| e.reason.contains("scanned bytes")),
        "{:?}",
        end.map(|e| e.len())
    );
}

#[test]
fn an_ole10native_payload_is_carved_past_its_header() {
    const PAYLOAD: &[u8] = b"MALWARETEST-embedded-package-payload";

    let mut stream = Vec::new();
    stream.extend_from_slice(&0u32.to_le_bytes()); // total size (unused)
    stream.extend_from_slice(&2u16.to_le_bytes()); // flags
    stream.extend_from_slice(b"invoice.exe\0"); // label
    stream.extend_from_slice(b"C:\\Users\\x\\invoice.exe\0"); // original path
    stream.extend_from_slice(b"C:\\Temp\\invoice.exe\0"); // temp path
    stream.extend_from_slice(&(PAYLOAD.len() as u32).to_le_bytes());
    stream.extend_from_slice(PAYLOAD);

    let cursor = std::io::Cursor::new(Vec::<u8>::new());
    let mut cf = cfb::CompoundFile::create(cursor).expect("create cfb");
    {
        let mut s = cf
            .create_stream("/\u{1}Ole10Native")
            .expect("create stream");
        s.write_all(&stream).expect("write");
        s.flush().expect("flush");
    }
    cf.flush().expect("flush cfb");
    let blob = cf.into_inner().into_inner();

    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Ole, &blob, &mut budget).expect("extract OLE");
    let carved = entries
        .iter()
        .find(|e| e.name.contains("Ole10Native-payload"))
        .unwrap_or_else(|| {
            panic!(
                "the embedded payload must be carved; got {:?}",
                entries.iter().map(|e| &e.name).collect::<Vec<_>>()
            )
        });
    assert_eq!(
        carved.data, PAYLOAD,
        "the carve must start after the header, not at the stream start"
    );
}

/// The header as Office writes it, from a live Word dropper: after the file
/// name, a reserved word and the temp path counted rather than NUL-delimited.
/// Read as a third string, the reserved word's leading zero ended it at once,
/// the payload started in the middle of the header, and the encrypted
/// document inside was never recognised as one.
#[test]
fn an_ole10native_payload_with_a_counted_temp_path_is_carved() {
    const PAYLOAD: &[u8] = b"MALWARETEST-embedded-package-payload";
    let temp = b"C:\\Users\\x\\AppData\\Local\\Temp\\zoro.kl\0";

    let mut stream = Vec::new();
    stream.extend_from_slice(&0u32.to_le_bytes()); // total size (unused)
    stream.extend_from_slice(&2u16.to_le_bytes()); // flags
    stream.extend_from_slice(b"zoro.kl\0"); // label
    stream.extend_from_slice(b"C:\\Users\\x\\Desktop\\zoro.kl\0"); // original path
    stream.extend_from_slice(&0x0003_0000u32.to_le_bytes()); // reserved
    stream.extend_from_slice(&(temp.len() as u32).to_le_bytes());
    stream.extend_from_slice(temp);
    stream.extend_from_slice(&(PAYLOAD.len() as u32).to_le_bytes());
    stream.extend_from_slice(PAYLOAD);

    let mut cf = cfb::CompoundFile::create(std::io::Cursor::new(Vec::<u8>::new())).unwrap();
    cf.create_stream("/\u{1}Ole10Native")
        .unwrap()
        .write_all(&stream)
        .unwrap();
    let blob = cf.into_inner().into_inner();

    let entries = extract(Format::Ole, &blob, &mut Budget::new(Limits::default())).unwrap();
    let carved = entries
        .iter()
        .find(|e| e.name.contains("Ole10Native-payload"))
        .expect("the payload");
    assert_eq!(carved.data, PAYLOAD);
}

/// A payload the budget has no room for is a member that says so, where it was
/// dropped without a word.
#[test]
fn an_ole10native_payload_over_the_budget_is_reported_not_dropped() {
    let payload = vec![0x41u8; 4096];
    let mut stream = Vec::new();
    stream.extend_from_slice(&0u32.to_le_bytes());
    stream.extend_from_slice(&2u16.to_le_bytes());
    stream.extend_from_slice(b"invoice.exe\0");
    stream.extend_from_slice(b"C:\\Users\\x\\invoice.exe\0");
    stream.extend_from_slice(b"C:\\Temp\\invoice.exe\0");
    stream.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    stream.extend_from_slice(&payload);

    let mut cf = cfb::CompoundFile::create(std::io::Cursor::new(Vec::<u8>::new())).unwrap();
    cf.create_stream("/\u{1}Ole10Native")
        .unwrap()
        .write_all(&stream)
        .unwrap();
    cf.flush().unwrap();
    let blob = cf.into_inner().into_inner();

    // Room for the stream and not for the payload carved out of it.
    let mut limits = Limits::default();
    limits.max_extracted_bytes = stream.len() as u64 + 512;
    let mut budget = Budget::new(limits);
    let entries = extract(Format::Ole, &blob, &mut budget).expect("extract OLE");
    let carved = entries
        .iter()
        .find(|e| e.name.contains("Ole10Native-payload"))
        .unwrap_or_else(|| {
            panic!(
                "the payload must be reported; got {:?}",
                entries.iter().map(|e| &e.name).collect::<Vec<_>>()
            )
        });
    assert!(carved.unsupported.is_some(), "{:?}", carved.unsupported);
}
