//! Regression: `.cdb` container-metadata signatures that match on a member's
//! FILENAME (e.g. ClamAV's `Archive.Filetype.DualExtJS`, which flags a
//! double-extension `*.pdf.js` inside a ZIP) must fire on the STREAMED container
//! path, the path ZIP/OOXML actually take via the daemon and CLI. This path had
//! no CDB matching, so these detections were silently missed. It also exercises
//! the 1-based `FilePos` semantics (ClamAV counts members from 1).

use exav_core::{ScanOptions, Verdict, loader, scan_seekable};
use std::io::Cursor;

fn db_with_dualext() -> exav_core::Scanner {
    // The real daily.cvd sig (double-extension JS inside a ZIP, FilePos:1).
    let cdb = r"Archive.Filetype.DualExtJS-6168221-2:CL_TYPE_ZIP:*:^[^/\\]+\.(doc|xls|ppt|pdf|png|gif|jpeg)\.js$:*:*:*:1:*:";
    let mut loader = loader::Builder::new();
    loader.add_named_bytes("t.cdb", cdb.as_bytes(), true);
    loader.build().expect("build db")
}

fn fixture(name: &str) -> Vec<u8> {
    let p = format!("{}/tests/fixtures/cdb/{name}", env!("CARGO_MANIFEST_DIR"));
    exav_core::unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

#[test]
fn dual_extension_js_detected_on_streamed_zip() {
    let db = db_with_dualext();
    let zip = fixture("dualext.zip"); // member: PurchaseOrder_20260605.pdf.js
    match scan_seekable(
        &db,
        Cursor::new(&zip),
        zip.len() as u64,
        &ScanOptions::default(),
    )
    .unwrap()
    .verdict
    {
        Verdict::Infected { signature, .. } => {
            assert_eq!(signature, "Archive.Filetype.DualExtJS-6168221-2")
        }
        other => panic!("expected DualExtJS detection, got {other:?}"),
    }
}

/// A member marked encrypted over cleartext is scanned as it is stored and as
/// what the passwords give: it is one member, and the next one is the second.
#[cfg(feature = "decrypt")]
#[test]
fn a_member_read_in_several_ways_has_one_position() {
    use exav_core::unpack::zip_write::{FileOptions, Method, ZipWriter};
    use std::io::Write;
    let mut w = ZipWriter::new(Cursor::new(Vec::new()));
    let stored = FileOptions::default().method(Method::Stored);
    for name in ["first.txt", "second.txt"] {
        w.start_file(name, stored).unwrap();
        w.write_all(b"the same words in each member").unwrap();
    }
    let mut zip = w.finish().unwrap().into_inner();
    // The encryption bit of the first member, in both its headers.
    let central = zip.windows(4).position(|b| b == b"PK\x01\x02").unwrap();
    zip[6] |= 1;
    zip[central + 8] |= 1;
    let mut opts = ScanOptions::default();
    // The one-byte check of the cipher lets about one in 256 through.
    opts.passwords = (0..2000).map(|n| n.to_string()).collect();
    let at = |pos: u32| {
        let cdb = format!("Test.Second:CL_TYPE_ZIP:*:second:*:*:*:{pos}:*:");
        let mut loader = loader::Builder::new();
        loader.add_named_bytes("t.cdb", cdb.as_bytes(), true);
        let db = loader.build().expect("build db");
        let report = scan_seekable(&db, Cursor::new(&zip), zip.len() as u64, &opts).unwrap();
        matches!(report.verdict, Verdict::Infected { .. })
    };
    let matched: Vec<u32> = (1..30).filter(|&pos| at(pos)).collect();
    assert_eq!(matched, [2]);
}

#[test]
fn single_extension_not_flagged() {
    let db = db_with_dualext();
    let zip = fixture("benign.zip"); // member: report.pdf
    assert!(
        !matches!(
            scan_seekable(
                &db,
                Cursor::new(&zip),
                zip.len() as u64,
                &ScanOptions::default()
            )
            .unwrap()
            .verdict,
            Verdict::Infected { .. }
        ),
        "a benign single-extension member must not be flagged"
    );
}
