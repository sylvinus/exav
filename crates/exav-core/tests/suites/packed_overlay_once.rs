//! The archive after a packed executable is walked once.
//!
//! A packed executable is read by the reader of its packer, which surfaces the
//! archive after its image as the member `sfx-payload`. The scan then also
//! carves the executables and archives out of the file, which found the same
//! archive again, and the executable inside it. Each level of a packed
//! executable that carries a stored ZIP holding the next one was read three
//! times, so the work grew threefold per level.

use super::limits_alerts::marked_spinning_pe;
use exav_core::{ScanOptions, Scanner, Verdict, analyze, loader};
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
use std::io::Write;

const MARKER: &[u8] = b"INNERMOST-MARKER-OF-THE-NESTED-FILE";

fn scanner() -> Scanner {
    let hex: String = MARKER.iter().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.ndb",
        format!("Test.Innermost:0:*:{hex}\n").as_bytes(),
        true,
    );
    l.build().expect("build database")
}

/// A packed executable (entry point in a writable section after the first,
/// a stub that stops at once) named `name` on its first section, then `tail`.
pub(super) fn packed_pe(name: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut d = marked_spinning_pe(name);
    d[0x400..0x402].fill(0);
    d.extend_from_slice(tail);
    d
}

pub(super) fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file(name, FileOptions::default().method(Method::Stored))
        .unwrap();
    z.write_all(data).unwrap();
    z.finish().unwrap().into_inner()
}

/// `levels` packed executables, each carrying a stored ZIP that holds the
/// next. The innermost carries `MARKER`. Also the length of each level.
fn nested(name: &[u8], levels: usize, marker: bool) -> (Vec<u8>, Vec<usize>) {
    let mut inner = packed_pe(name, if marker { MARKER } else { b"" });
    let mut sizes = vec![inner.len()];
    for i in 1..levels {
        inner = packed_pe(name, &stored_zip(&format!("inner{i}.exe"), &inner));
        sizes.push(inner.len());
    }
    (inner, sizes)
}

/// The least `--max-scanned-bytes` a scan of `blob` ends under without a
/// limit: the bytes it scans, nested objects included.
pub(super) fn scanned_bytes(db: &Scanner, blob: &[u8]) -> u64 {
    let ends_in_limit = |budget: u64| {
        let mut opts = ScanOptions::default();
        opts.limits.max_scanned_bytes = budget;
        matches!(
            analyze(db, blob, &opts).verdict,
            Verdict::LimitsExceeded { .. }
        )
    };
    let (mut low, mut high) = (0, 1u64 << 40);
    assert!(!ends_in_limit(high), "a limit with no budget in the way");
    while low + 1 < high {
        let mid = (low + high) / 2;
        if ends_in_limit(mid) {
            low = mid;
        } else {
            high = mid;
        }
    }
    high
}

/// The work is the size of each level once, not a multiple of it per level
/// below.
#[test]
fn each_level_of_a_packed_executable_with_an_archive_is_scanned_once() {
    let db = scanner();
    // The generic shape of a packed file, and a named packer.
    for name in [&b".text"[..], b".aspack"] {
        let (blob, sizes) = nested(name, 6, false);
        let scanned = scanned_bytes(&db, &blob);
        // Each level is scanned as the executable and as the archive it
        // carries: at most twice its size. Every other route to the archive
        // multiplies that by the levels below.
        let all: usize = sizes.iter().sum();
        assert!(
            scanned <= 2 * all as u64,
            "{}: {scanned} bytes scanned for levels of {all} bytes in all",
            String::from_utf8_lossy(name)
        );
    }
}

/// What is inside the innermost level is still found.
#[test]
fn the_innermost_level_is_still_reached() {
    let db = scanner();
    for name in [&b".text"[..], b".aspack"] {
        let (blob, _) = nested(name, 6, true);
        match analyze(&db, &blob, &ScanOptions::default()).verdict {
            Verdict::Infected { signature, .. } => assert_eq!(signature, "Test.Innermost"),
            other => panic!("{}: {other:?}", String::from_utf8_lossy(name)),
        }
    }
}
