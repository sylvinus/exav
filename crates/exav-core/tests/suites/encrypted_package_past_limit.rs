//! A password-protected OOXML package (a compound file holding `EncryptionInfo`
//! and `EncryptedPackage`) over `--max-object-bytes` is decrypted as it is
//! read, so the ZIP inside it is scanned through the block cache like any
//! other large member. The answer is the one a scan of the same file held in
//! memory gives.

use exav_core::{ScanOptions, Scanner, Verdict, analyze, loader, scan_seekable};
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
use std::io::{Cursor, Write};

/// What a scan may hold of an object: every file here is over it.
const LIMIT: u64 = 16 * 1024;
const MARKER: &[u8] = b"EXAV-package-marker-9c41";

/// The stored part: three times the limit of bytes no signature is made of.
fn filler() -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    (0..3 * LIMIT as usize)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect()
}

/// A ZIP of a part with the marker and the stored part.
fn package() -> Vec<u8> {
    let mut z = ZipWriter::new(Cursor::new(Vec::new()));
    z.start_file(
        "word/document.xml",
        FileOptions::default().method(Method::Deflated),
    )
    .unwrap();
    z.write_all(b"<w:t>").unwrap();
    z.write_all(MARKER).unwrap();
    z.write_all(b"</w:t>").unwrap();
    z.start_file(
        "media/filler.bin",
        FileOptions::default().method(Method::Stored),
    )
    .unwrap();
    z.write_all(&filler()).unwrap();
    z.finish().unwrap().into_inner()
}

/// The package encrypted with `password` and wrapped in a compound file.
fn encrypted(agile: bool, password: &str) -> Vec<u8> {
    let (info, package) = exav_unpack::encrypt_ooxml(&package(), password, agile);
    exav_unpack::cfb::build(&[("EncryptionInfo", &info), ("EncryptedPackage", &package)])
}

fn db() -> Scanner {
    let hex: String = MARKER.iter().map(|b| format!("{b:02x}")).collect();
    let mut b = loader::Builder::new();
    b.add_named_bytes(
        "a.ndb",
        format!("Test.Package.Marker:0:*:{hex}\n").as_bytes(),
        true,
    );
    b.build().expect("build db")
}

fn options(passwords: &[&str]) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.passwords = passwords.iter().map(|p| p.to_string()).collect();
    // A member over the limit is read from where it is spilled.
    o.spill = Some(std::sync::Arc::new(exav_unpack::spill::MemSpill::new()));
    o
}

/// `file` over the limit, read through a small cache.
fn streamed(db: &Scanner, file: &[u8], mut o: ScanOptions) -> Verdict {
    assert!(file.len() as u64 > LIMIT);
    o.limits.max_buffer_bytes = LIMIT;
    o.object_cache_block_bytes = 4096;
    o.object_cache_bytes = 4 * 4096;
    scan_seekable(db, Cursor::new(file.to_vec()), file.len() as u64, &o)
        .expect("scan")
        .verdict
}

fn infected(v: &Verdict) -> Option<&str> {
    match v {
        Verdict::Infected { signature, .. } => Some(signature),
        _ => None,
    }
}

/// The default passwords open a package of either scheme, and the signature
/// in it is found read through the cache as it is held.
#[test]
fn a_package_over_the_limit_is_decrypted_with_the_default_passwords() {
    let db = db();
    for agile in [false, true] {
        for password in ["VelvetSweatshop", ""] {
            let file = encrypted(agile, password);
            let held = analyze(&db, &file, &options(&[])).verdict;
            assert_eq!(
                infected(&held),
                Some("Test.Package.Marker"),
                "{agile} {password:?}: {held:?}"
            );
            let v = streamed(&db, &file, options(&[]));
            assert_eq!(
                infected(&v),
                Some("Test.Package.Marker"),
                "{agile} {password:?}: {v:?}"
            );
        }
    }
}

/// Every byte of a large part comes out right, whatever segment it is in: a
/// signature of the MD5 of the whole stored part is found.
#[test]
fn a_package_over_the_limit_is_decrypted_to_the_last_byte() {
    use md5::{Digest, Md5};
    let hash: String = Md5::digest(filler())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut b = loader::Builder::new();
    let line = format!("{hash}:{}:Test.Package.Filler\n", filler().len());
    b.add_named_bytes("a.hdb", line.as_bytes(), true);
    let db = b.build().expect("build db");
    for agile in [false, true] {
        let file = encrypted(agile, "");
        let held = analyze(&db, &file, &options(&[])).verdict;
        assert_eq!(
            infected(&held),
            Some("Test.Package.Filler"),
            "{agile}: {held:?}"
        );
        let v = streamed(&db, &file, options(&[]));
        assert_eq!(infected(&v), Some("Test.Package.Filler"), "{agile}: {v:?}");
    }
}

/// A password the caller gives opens it, and without it the package is
/// reported as encrypted, held or read through the cache, never clean.
#[test]
fn a_package_over_the_limit_with_another_password_is_opened_only_by_it() {
    let db = db();
    for agile in [false, true] {
        let file = encrypted(agile, "hunter2");
        let held = analyze(&db, &file, &options(&["hunter2"])).verdict;
        assert_eq!(
            infected(&held),
            Some("Test.Package.Marker"),
            "{agile}: {held:?}"
        );
        let v = streamed(&db, &file, options(&["hunter2"]));
        assert_eq!(infected(&v), Some("Test.Package.Marker"), "{agile}: {v:?}");

        let held = analyze(&db, &file, &options(&[])).verdict;
        let v = streamed(&db, &file, options(&[]));
        for (who, v) in [("held", &held), ("streamed", &v)] {
            assert!(infected(v).is_none(), "{agile} {who}: {v:?}");
            assert!(!matches!(v, Verdict::Clean), "{agile} {who}: {v:?}");
            assert!(
                format!("{v:?}").contains("encrypted Office document"),
                "{agile} {who}: {v:?}"
            );
        }
    }
}

/// A package a default password opened was encrypted, and is said to have
/// been under `--alert-encrypted`, as a decrypted legacy stream is: held or
/// read through the cache, and a signature in it comes first.
#[test]
fn a_decrypted_package_is_still_reported_as_encrypted() {
    let marker_db = db();
    let no_marker = Scanner::builtin();
    for agile in [false, true] {
        let file = encrypted(agile, "");
        let alert = || {
            let mut o = options(&[]);
            o.alert_encrypted = true;
            o
        };
        let held = analyze(&no_marker, &file, &alert()).verdict;
        let v = streamed(&no_marker, &file, alert());
        for (who, v) in [("held", &held), ("streamed", &v)] {
            assert_eq!(
                infected(v),
                Some("Heuristics.Encrypted.OLE2"),
                "{agile} {who}: {v:?}"
            );
        }
        // Off by default.
        let held = analyze(&no_marker, &file, &options(&[])).verdict;
        assert!(infected(&held).is_none(), "{agile}: {held:?}");

        let held = analyze(&marker_db, &file, &alert()).verdict;
        let v = streamed(&marker_db, &file, alert());
        for (who, v) in [("held", &held), ("streamed", &v)] {
            assert_eq!(
                infected(v),
                Some("Test.Package.Marker"),
                "{agile} {who}: {v:?}"
            );
        }
    }
}
