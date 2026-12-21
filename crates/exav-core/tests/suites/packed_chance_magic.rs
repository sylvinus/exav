//! An archive magic in the packed sections of an executable is not a payload.
//!
//! The sections of a packed executable hold what the packer made of the
//! program, and the magics of the archive formats an executable is searched for
//! (ARJ's is two bytes) turn up in such data by chance. A file once read as a
//! self-extractor by one of them was never given to its packer's reader, and
//! ended `OK` with its image unread. A packed executable ends `PARTIAL` when
//! its image is not unpacked, whatever its sections hold.

use super::limits_alerts::marked_spinning_pe;
use exav_core::{ScanOptions, Scanner, Verdict, analyze, loader};
use exav_unpack::zip_write::{FileOptions, ZipWriter};
use std::io::Write;

fn scanner() -> Scanner {
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", b"Zzz.Never:0:*:deadbeefdeadbeefdead\n", true);
    l.build().expect("build database")
}

/// A packed executable whose stub unpacks nothing and ends at once, with the
/// marker section `name`, and `plant` in the raw data of its second section.
fn packed_pe_holding(name: &[u8], plant: &[u8]) -> Vec<u8> {
    let mut d = marked_spinning_pe(name);
    d[0x400..0x402].fill(0); // the stub: no longer a loop
    d[0x600..0x600 + plant.len()].copy_from_slice(plant);
    d
}

/// An ARJ main header with the CRC-32 `arj` writes after it.
fn arj_header() -> Vec<u8> {
    let mut bytes = vec![0x22, 0x0b, 0x01, 0x02, 0x10, 0x00, 0x02];
    bytes.resize(41, 0);
    let mut h = vec![0x60, 0xea];
    h.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    h.extend_from_slice(&bytes);
    h.extend_from_slice(&crc32fast::hash(&bytes).to_le_bytes());
    h
}

fn zip() -> Vec<u8> {
    let mut w = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file("a.txt", FileOptions::default()).unwrap();
    w.write_all(b"MALWARETEST").unwrap();
    w.finish().unwrap().into_inner()
}

#[test]
fn a_packed_executable_with_a_magic_in_its_sections_is_partial_not_ok() {
    let db = scanner();
    // The header fields of an ARJ main header with no CRC after it, which is
    // what chance gives; then what a CRC-checked header, a ZIP and a RAR
    // header look like.
    let chance = [
        0x60, 0xea, 0x00, 0x01, 0x1e, 0x0b, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    let plants: [(&str, Vec<u8>); 4] = [
        ("an ARJ header without its CRC", chance.to_vec()),
        ("an ARJ header", arj_header()),
        ("a ZIP", zip()),
        (
            "a RAR signature",
            b"Rar!\x1a\x07\x00\x11\x22\x33\x44".to_vec(),
        ),
    ];
    for name in [&b".aspack"[..], b"UPX0", b".nsp0", b".vmp0"] {
        for (what, plant) in &plants {
            let blob = packed_pe_holding(name, plant);
            let verdict = analyze(&db, &blob, &ScanOptions::default()).verdict;
            assert!(
                matches!(verdict, Verdict::Unscannable { .. }),
                "{} with {what} inside: {verdict:?}",
                String::from_utf8_lossy(name)
            );
        }
    }
}
