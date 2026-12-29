#![no_main]
//! `pdf_draw` on documents written from the input: page operators and the
//! objects they use, each piece with a repeat count
//! (`fuzz/support/src/pdf.rs`), so that growth and nesting are one mutation
//! away.
//!
//! The first byte chooses the limits (`pdf_draw_check::limits`), then whether
//! the forms are transparency groups (bit 6) and the streams left plain
//! (bit 7). Seeds: `fuzz/seeds/pdf_ops/make.py`.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;
use libfuzzer_sys::fuzz_target;

#[path = "pdf_draw_check.rs"]
mod pdf_draw_check;

fn deflate(data: &[u8]) -> Vec<u8> {
    let mut out = ZlibEncoder::new(Vec::new(), Compression::fast());
    out.write_all(data).expect("into memory");
    out.finish().expect("into memory")
}

fuzz_target!(|data: &[u8]| {
    let Some((&choice, records)) = data.split_first() else {
        return;
    };
    let plain = choice & 0x80 != 0;
    let pdf = exav_fuzz_support::pdf::write(
        records,
        choice & 0x40 != 0,
        (!plain).then_some(&deflate as exav_fuzz_support::pdf::Deflate<'_>),
    );
    pdf_draw_check::check(pdf, pdf_draw_check::limits(choice & 0x3F));
});
