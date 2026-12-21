//! A program after the end of an installer's data is scanned.
//!
//! An installer (NSIS, AutoIt, InstallShield, Inno Setup) was read by its own
//! reader and the scan ended there: a program stapled after its data was
//! never looked at, and the file was `OK`. What the installer's members come
//! from is not carved, and what is outside it is, as for a self-extractor.
//! The program is UPX packed here, so that it is found only once it is carved
//! out and unpacked.

use super::carve_after_archive::{found, options, program, scanner, tiny_pe};
use super::ishield_msi::{Stored, setup};
use super::packed_overlay_once::scanned_bytes;
use exav_core::ScanOptions;
use flate2::{Compression, write::DeflateEncoder};
use std::io::Write;

/// The script GUID that comes before the marker of a compiled AutoIt script.
const GUID: [u8; 16] = [
    0xA3, 0x48, 0x4B, 0xBE, 0x98, 0x6C, 0x4A, 0xA9, 0x99, 0x4C, 0x53, 0x0A, 0x86, 0xD6, 0x48, 0x7D,
];

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// `host`, then the installer of NSIS that holds `block`, compressed or as it
/// stands.
fn nsis(host: &[u8], block: &[u8], compressed: bool) -> Vec<u8> {
    nsis_blocks(host, &[block], compressed)
}

/// `host`, then the installer of NSIS that holds `blocks`: the firstheader,
/// each block with its size, a CRC-32.
fn nsis_blocks(host: &[u8], blocks: &[&[u8]], compressed: bool) -> Vec<u8> {
    let data: usize = blocks.iter().map(|b| 4 + b.len()).sum();
    let mut f = host.to_vec();
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&[0xEF, 0xBE, 0xAD, 0xDE]);
    f.extend_from_slice(b"NullsoftInst");
    f.extend_from_slice(&0u32.to_le_bytes());
    f.extend_from_slice(&((0x1c + data + 4) as u32).to_le_bytes());
    let flag = if compressed { 0x8000_0000 } else { 0 };
    for block in blocks {
        f.extend_from_slice(&(block.len() as u32 | flag).to_le_bytes());
        f.extend_from_slice(block);
    }
    f.extend_from_slice(&0u32.to_le_bytes());
    f
}

/// `host`, then a compiled AutoIt script with no record: its marker, and
/// bytes that are no record.
fn autoit(host: &[u8]) -> Vec<u8> {
    let mut f = host.to_vec();
    f.extend_from_slice(&GUID);
    f.extend_from_slice(b"AU3!EA06");
    f.extend((0..1000).map(|i| (i % 251) as u8));
    f
}

/// A setup executable of InstallShield with `inner` as a file stored as it is.
fn installshield(inner: &[u8]) -> Vec<u8> {
    setup(
        2,
        &[
            ("Setup.ini", b"[Startup]\r\n", Stored::Packed),
            ("inner.exe", inner, Stored::Plain),
        ],
    )
}

/// Installers that hold nothing a signature is for, each of a kind whose
/// members are not carved from the file.
fn hosts() -> Vec<(&'static str, Vec<u8>)> {
    let note = b"nothing to see in this installer, ".repeat(8);
    vec![
        ("nsis", nsis(&tiny_pe(), &deflate(&note), true)),
        ("autoit", autoit(&tiny_pe())),
        ("installshield", installshield(&note)),
    ]
}

/// The program is found after the installer, as it is when nothing is
/// between it and a plain executable.
#[test]
fn a_program_after_an_installer_is_scanned() {
    let (db, program) = (scanner(), program());
    for (opts_name, opts) in options() {
        for (host_name, host) in hosts() {
            let case = |what: &str| format!("{opts_name}: {host_name}, {what}");
            assert!(!found(&db, &host, &opts), "{}", case("the host alone"));
            let blob = [host.as_slice(), &program].concat();
            assert!(found(&db, &blob, &opts), "{}", case("a program after"));
        }
    }
}

/// `levels` installers of `kind`, each holding the next as a member stored as
/// it is and followed by an executable. The innermost is `innermost`. Also the
/// length of each level.
fn nested(kind: &str, levels: usize, innermost: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let mut inner = innermost.to_vec();
    let mut sizes = vec![inner.len()];
    for _ in 1..levels {
        inner = [
            match kind {
                "nsis" => nsis(&tiny_pe(), &inner, false),
                _ => installshield(&inner),
            },
            tiny_pe(),
        ]
        .concat();
        sizes.push(inner.len());
    }
    (inner, sizes)
}

/// Carving what is outside an installer's data does not carve what is inside
/// it: each level is read as the installer and as the member of the one
/// above, and not again for each level below.
#[test]
fn each_level_of_an_installer_with_an_executable_after_it_is_scanned_once() {
    let db = scanner();
    for kind in ["nsis", "installshield"] {
        let (blob, sizes) = nested(kind, 6, &tiny_pe());
        let (scanned, all) = (scanned_bytes(&db, &blob), sizes.iter().sum::<usize>());
        assert!(
            scanned <= 2 * all as u64,
            "{kind}: {scanned} bytes scanned for levels of {all} bytes in all"
        );
    }
}

/// The executables an installer holds, stored as they are, are scanned as its
/// members and not carved: they do not count toward the carving cap, so more
/// of them than the cap does not leave the installer not fully scanned, and
/// a program after the installer is still carved.
#[test]
fn the_files_of_an_installer_do_not_count_toward_the_carving_caps() {
    let (db, program) = (scanner(), program());
    let pe = tiny_pe();
    let blocks: Vec<&[u8]> = vec![&pe; 20];
    let host = nsis_blocks(&tiny_pe(), &blocks, false);
    let files: Vec<(String, &[u8], Stored)> = (0..20)
        .map(|i| (format!("f{i}.exe"), &pe[..], Stored::Plain))
        .collect();
    let mut listed: Vec<(&str, &[u8], Stored)> = vec![("a.ini", b"[Startup]", Stored::Packed)];
    listed.extend(files.iter().map(|(n, d, s)| (n.as_str(), *d, *s)));
    let shield = setup(listed.len() as u16, &listed);
    for (opts_name, opts) in options() {
        for (name, host) in [("nsis", &host), ("installshield", &shield)] {
            let verdict = exav_core::analyze(&db, host, &opts).verdict;
            assert_eq!(verdict, exav_core::Verdict::Clean, "{opts_name}: {name}");
            let blob = [host.as_slice(), &program].concat();
            assert!(
                found(&db, &blob, &opts),
                "{opts_name}: {name} and a program"
            );
        }
    }
}

/// What is inside the innermost level is still reached.
#[test]
fn the_innermost_level_is_still_reached() {
    let db = scanner();
    for kind in ["nsis", "installshield"] {
        let (blob, _) = nested(kind, 6, &program());
        assert!(found(&db, &blob, &ScanOptions::default()), "{kind}");
    }
}
