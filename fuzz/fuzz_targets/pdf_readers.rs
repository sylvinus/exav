#![no_main]
//! The PDF reader of the scanner against upstream. The scanner reads a PDF
//! with a patched copy of hayro-syntax 0.10.0 (`exav_unpack::hayro::syntax`),
//! for its members (streams, scripts, link targets) and its visible text. This
//! target gives each input to the scanner's walk and to upstream hayro-syntax
//! 0.10.0 from crates.io (a dependency of this workspace alone), and a
//! difference that leaves something unscanned is a finding: upstream lists a
//! stream the scanner does not emit, reads a script or a link target the
//! members lack, or opens a file the scanner found no stream in. A file the
//! scanner refuses as encrypted is reported by the scan, so it is not a
//! finding; nor is one whose encryption dictionary upstream cannot read, which
//! it opens as plain with cipher text for streams.
//!
//! The other differences (a stream decoded to other bytes, an object only the
//! copy reads, an unknown filter) are the patches and are expected. Upstream is
//! given a file only when the scanner read it whole. A panic inside upstream
//! is a finding here too, though the scanner contains it.
//!
//! Seeds: `scripts/fuzz-seeds.sh` (the `pdf_readers` directory, the PDFs of the
//! repository of at most 64 KiB). Run with `-max_len=65536`: hayro bounds
//! neither what a stream inflates to nor what an image declares, and the
//! comparison skips the image codecs and relies on the input's size for the
//! rest.
use exav_fuzz_support::alloc::bounded;
use exav_unpack::Limits;
use libfuzzer_sys::fuzz_target;

#[allow(dead_code)]
#[path = "../../crates/exav-unpack/tests/pdf_readers/mod.rs"]
mod pdf_readers;

fn tight_limits() -> Limits {
    let mut l = Limits::default();
    l.max_extracted_bytes = 1 << 20;
    l.max_members = 2000;
    l.max_compression_ratio = 100;
    l.max_buffer_bytes = 256 * 1024;
    l.max_scanned_bytes = 1 << 20;
    l.max_recursion = 2;
    l
}

/// Both readers' objects and the members listed, under limits of a few MiB.
const HELD: usize = 128 << 20;

fuzz_target!(|data: &[u8]| {
    let c = bounded(HELD, || pdf_readers::compare(data, &tight_limits()));
    if let Some(d) = c.differences.iter().find(|d| d.kind.is_miss()) {
        panic!("{:?}: {}", d.kind, d.detail);
    }
});
