#![no_main]
//! The drawn reading of a PDF's pages, as `--qr` takes it: the input is
//! given as a PDF to `exav_render::qr::search()`, the entry point exav-core
//! and exav-grep use. hayro interprets each page, the recorder keeps what it
//! draws as a scene, with its inline pictures, and the search draws the places
//! that may hold a code and reads them.
//! Every limit is small so that a run stays short (two pages, a megapixel,
//! five thousand shapes, half a second), and nothing is checked but that it
//! returns: a panic, a hang or an abort is the finding.
//!
//! Seeds: `fuzz/seeds/qr_drawn/` (written by exav-render's `qr` tests) and the
//! PDFs of the repository, encrypted ones among them, from
//! `scripts/fuzz-seeds.sh`. Run with `-max_len=65536`, the size of the seeds.
use exav_fuzz_support::alloc::bounded;
use exav_render::qr::{Settings, search};
use exav_unpack::Limits;
use libfuzzer_sys::fuzz_target;

fn settings() -> Settings {
    Settings {
        max_pixels: Some(1 << 20),
        max_millis: Some(500),
        max_codes: Some(4),
        max_finders: Some(256),
        max_grids: Some(64),
        max_frames: Some(2),
        max_draw_ops: Some(5000),
        max_pages: Some(2),
        max_grid_cells: Some(1 << 16),
        max_buffer_bytes: 1 << 20,
    }
}

fn limits() -> Limits {
    let mut l = Limits::default();
    l.max_extracted_bytes = 1 << 22;
    l.max_members = 2000;
    l.max_compression_ratio = 100;
    l.max_buffer_bytes = 1 << 20;
    l.max_scanned_bytes = 1 << 22;
    l.max_recursion = 2;
    l
}

/// The limits above allow a few MiB; the rest is fonts and surfaces.
const HELD: usize = 128 << 20;

fuzz_target!(|data: &[u8]| {
    let _ = bounded(HELD, || {
        search("fuzz.pdf", data, None, &settings(), &limits())
    });
});
