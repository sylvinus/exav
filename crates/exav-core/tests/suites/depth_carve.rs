//! An object at the depth limit that holds an archive or a program is not
//! carved, and the scan says so.

use std::io::Write;

use exav_core::{ScanOptions, Scanner, Verdict, analyze};

/// Bytes with no structure any reader knows.
fn noise(len: u32) -> Vec<u8> {
    (0..len)
        .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
        .collect()
}

fn verdict(data: &[u8], depth: u32) -> Verdict {
    let mut opts = ScanOptions::default();
    opts.limits.max_recursion = depth;
    analyze(&Scanner::builtin(), data, &opts).verdict
}

/// The test file, compressed.
fn gzip() -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    // Long enough that the deflate coder does not store it as it is.
    let payload = [exav_core::unpack::eicar(), &[b'A'; 2000]].concat();
    gz.write_all(&payload).unwrap();
    gz.finish().unwrap()
}

/// ZIP magics that hold nothing fill no carving count: more of them than the cap
/// are no limit, carved or at the depth limit, and the archive after them is
/// still looked at.
#[test]
#[cfg(feature = "all-formats")]
fn zip_magics_that_hold_nothing_are_no_carving_limit() {
    let mark = [&b"PK\x03\x04"[..], &[0xff; 60]].concat();
    let caps = ScanOptions::default().limits.max_carved_archives as usize;
    let marks = [noise(4096), mark.repeat(2 * caps)].concat();
    let data = [&marks[..], &gzip()].concat();
    for depth in [0, 16] {
        assert_eq!(verdict(&marks, depth), Verdict::Clean, "depth {depth}");
        assert_ne!(verdict(&data, depth), Verdict::Clean, "depth {depth}");
    }
    let found = verdict(&data, 16);
    assert!(matches!(found, Verdict::Infected { .. }), "{found:?}");
}

#[test]
fn an_archive_or_a_program_inside_a_file_at_the_depth_limit_is_a_limit() {
    let gzip = gzip();
    let program = include_bytes!("../testdata/tiny_pe32.exe").to_vec();
    for (label, inner) in [("gzip", gzip), ("program", program)] {
        let data = [noise(4096), inner, noise(4096)].concat();
        match verdict(&data, 0) {
            Verdict::LimitsExceeded { reason } => {
                assert!(reason.contains("recursion depth"), "{label}: {reason}")
            }
            other => panic!("{label}: {other:?}"),
        }
    }
    assert_eq!(verdict(&noise(8192), 0), Verdict::Clean);
}
