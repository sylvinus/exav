//! A program after the end of an archive that follows an executable is scanned.
//!
//! An archive after a program's image is read as a member of it, and it ran to
//! the end of the file as far as the carving that follows went: a program
//! stapled after the archive was taken for part of it, and never read. A
//! self-extractor did not carve at all. The program is UPX packed here, so
//! that it is found only once it is carved out and unpacked.
//!
//! The hosts and the archives are of every kind the member walk reads: a plain
//! executable (read as a self-extractor), a UPX one and a PE packer's, and
//! ZIP, RAR 4 and 5, and 7z.

use super::packed_overlay_once::{packed_pe, scanned_bytes, stored_zip};
use super::rar_damaged_header::{rar4_end, rar4_open, rar5_end, rar5_open};
use exav_core::{ScanOptions, Scanner, Verdict, analyze, loader};

/// A string of the program the fixtures are packed from, which the packed
/// bytes do not hold.
const MARKER: &[u8] = b"EXAV-UPX-PE-MARKER-DATA-0123456789";

pub(super) fn scanner() -> Scanner {
    let hex: String = MARKER.iter().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.ndb",
        format!("Test.Unpacked:0:*:{hex}\n").as_bytes(),
        true,
    );
    l.build().expect("build database")
}

fn fixture(rel: &str) -> Vec<u8> {
    let p = format!(
        "{}/../exav-unpack/tests/fixtures/{rel}",
        env!("CARGO_MANIFEST_DIR")
    );
    exav_core::unpack::read_fixture(&p).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

pub(super) fn tiny_pe() -> Vec<u8> {
    include_bytes!("../testdata/tiny_pe32.exe").to_vec()
}

/// The program after the archive: UPX packed, its image holding `MARKER`.
pub(super) fn program() -> Vec<u8> {
    let packed = fixture("upx_pe/lzma_32.exe");
    assert!(
        !packed.windows(MARKER.len()).any(|w| w == MARKER),
        "the marker is in the packed bytes"
    );
    packed
}

/// Executables that carry no marker, each followed by an archive by the
/// reader of what it is.
fn hosts() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("plain", tiny_pe()),
        ("upx", packed_pe(b"UPX0", b"")),
        ("pe packer", packed_pe(b".aspack", b"")),
    ]
}

/// Archives of a clean member, each whole: its own end is known.
fn archives() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("zip", stored_zip("a.txt", b"nothing to see")),
        (
            "rar4",
            [rar4_open(b"a.txt", b"nothing to see"), rar4_end()].concat(),
        ),
        (
            "rar5",
            [rar5_open(b"a.txt", b"nothing to see"), rar5_end()].concat(),
        ),
        ("7z", fixture("7z/lzma2_text.7z")),
    ]
}

pub(super) fn options() -> Vec<(&'static str, ScanOptions)> {
    vec![
        ("default", ScanOptions::default()),
        ("compat", ScanOptions::clamav_compat()),
    ]
}

pub(super) fn found(db: &Scanner, blob: &[u8], opts: &ScanOptions) -> bool {
    match analyze(db, blob, opts).verdict {
        Verdict::Infected { signature, .. } => {
            assert_eq!(signature, "Test.Unpacked");
            true
        }
        // A packed host whose stub recovers nothing is not clean.
        Verdict::Clean | Verdict::Unscannable { .. } => false,
        other => panic!("neither found nor clean: {other:?}"),
    }
}

/// The program is found after the archive, as it is when nothing is between
/// it and the host.
#[test]
fn a_program_after_an_archive_is_scanned() {
    let (db, program) = (scanner(), program());
    for (opts_name, opts) in options() {
        for (host_name, host) in hosts() {
            let case = |archive: &str| format!("{opts_name}: {host_name} host, {archive}");
            assert!(
                !found(&db, &host, &opts),
                "{}",
                case("the host alone is clean")
            );
            assert!(
                found(&db, &[host.as_slice(), &program].concat(), &opts),
                "{}",
                case("no archive")
            );
            for (archive_name, archive) in archives() {
                let with = [host.as_slice(), &archive].concat();
                assert!(!found(&db, &with, &opts), "{}", case(archive_name));
                let blob = [with, program.clone()].concat();
                assert!(found(&db, &blob, &opts), "{}", case(archive_name));
            }
        }
    }
}

/// The same after a ZIP with a comment, which its end record is followed by.
#[test]
fn a_program_after_a_zip_with_a_comment_is_scanned() {
    let (db, program) = (scanner(), program());
    let mut z = exav_unpack::zip_write::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file("a.txt", exav_unpack::zip_write::FileOptions::default())
        .unwrap();
    std::io::Write::write_all(&mut z, b"nothing to see").unwrap();
    z.set_comment("a comment, then the program").unwrap();
    let zip = z.finish().unwrap().into_inner();
    for (host_name, host) in hosts() {
        let blob = [host.as_slice(), &zip, &program].concat();
        assert!(
            found(&db, &blob, &ScanOptions::default()),
            "{host_name} host"
        );
    }
}

/// A ZIP of `members`, each stored as it is.
fn zip_of(members: &[Vec<u8>]) -> Vec<u8> {
    let mut z = exav_unpack::zip_write::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let stored = exav_unpack::zip_write::FileOptions::default()
        .method(exav_unpack::zip_write::Method::Stored);
    for (i, m) in members.iter().enumerate() {
        z.start_file(&format!("m{i}"), stored).unwrap();
        std::io::Write::write_all(&mut z, m).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut gz, data).unwrap();
    gz.finish().unwrap()
}

/// What the archive of a self-extractor holds is scanned as its members and
/// is not carved, so it does not count toward the carving caps (16 executables
/// and 32 archives of a kind): more of them than a cap, in an archive that
/// holds only whole files, does not leave the file not fully scanned, and a
/// program after the archive is still carved.
#[test]
fn what_an_archive_holds_does_not_count_toward_the_carving_caps() {
    let (db, program) = (scanner(), program());
    let executables = zip_of(&vec![tiny_pe(); 20]);
    let archives = zip_of(&vec![gzip(b"nothing to see in this member"); 40]);
    for (opts_name, opts) in options() {
        for (what, archive) in [("executables", &executables), ("archives", &archives)] {
            let host = [tiny_pe(), archive.clone()].concat();
            let verdict = analyze(&db, &host, &opts).verdict;
            assert_eq!(verdict, Verdict::Clean, "{opts_name}: {what}");
            let blob = [host, program.clone()].concat();
            assert!(
                found(&db, &blob, &opts),
                "{opts_name}: {what} and a program"
            );
        }
    }
}

/// `levels` executables, each carrying a stored ZIP that holds the next, and
/// a program after the ZIP. The innermost is `innermost`. Also the length of
/// each level.
fn nested(levels: usize, innermost: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let mut inner = innermost.to_vec();
    let mut sizes = vec![inner.len()];
    for i in 1..levels {
        inner = [
            tiny_pe(),
            stored_zip(&format!("inner{i}.exe"), &inner),
            tiny_pe(),
        ]
        .concat();
        sizes.push(inner.len());
    }
    (inner, sizes)
}

/// Carving what follows an archive does not carve what is inside it: each
/// level is read as the executable and as the archive it carries, and not
/// again for each level below.
#[test]
fn each_level_of_an_executable_with_an_archive_and_a_program_is_scanned_once() {
    let db = scanner();
    let (blob, sizes) = nested(6, &tiny_pe());
    let (scanned, all) = (scanned_bytes(&db, &blob), sizes.iter().sum::<usize>());
    assert!(
        scanned <= 2 * all as u64,
        "{scanned} bytes scanned for levels of {all} bytes in all"
    );
}

/// ZIPs stapled one after another each have an end record and a directory of
/// their own: one carved out of the file is its own members, and not those of
/// the ZIPs after it, which would count `n (n + 1) / 2` members for `n` ZIPs
/// against `--max-members`. The first is read with the whole of what follows
/// the stub, as a self-extractor's payload (that member, and `n` of its own),
/// and each of the others is one member.
#[test]
fn zips_one_after_another_are_each_their_own_members() {
    let n = 12;
    let mut blob = tiny_pe();
    for i in 0..n {
        blob.extend(stored_zip(&format!("m{i}.txt"), b"nothing to see"));
    }
    let db = Scanner::builtin();
    let members = |most: usize| {
        let mut o = ScanOptions::default();
        o.limits.max_members = most as u64;
        analyze(&db, &blob, &o).verdict
    };
    assert_eq!(members(2 * n), Verdict::Clean);
    assert!(matches!(members(2 * n - 1), Verdict::LimitsExceeded { .. }));
}

/// What is inside the innermost level is still reached.
#[test]
fn the_innermost_level_is_still_reached() {
    let db = scanner();
    let (blob, _) = nested(6, &program());
    assert!(found(&db, &blob, &ScanOptions::default()));
}
