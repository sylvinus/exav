#![no_main]
//! A presentation into pictures, as `exav-render-pptx` draws it. The input is the
//! parts of the package (`office_check`), so mutations reach the XML. Seeds:
//! `fuzz/seeds/office/make.py`. Run with `-max_len=65536`.
use libfuzzer_sys::fuzz_target;

#[path = "office_check.rs"]
mod office_check;

fuzz_target!(|data: &[u8]| {
    office_check::check_parts(office_check::Kind::Pptx, data);
});
