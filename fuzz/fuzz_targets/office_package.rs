#![no_main]
//! An Office package as it comes: the first byte picks the format, the rest is
//! the file. Mutations reach the ZIP and what reads it. Seeds:
//! `fuzz/seeds/office/make.py`. Run with `-max_len=65536`.
use libfuzzer_sys::fuzz_target;

#[path = "office_check.rs"]
mod office_check;

fuzz_target!(|data: &[u8]| {
    let Some((&first, file)) = data.split_first() else {
        return;
    };
    let kind = match first % 3 {
        0 => office_check::Kind::Docx,
        1 => office_check::Kind::Xlsx,
        _ => office_check::Kind::Pptx,
    };
    office_check::check(kind, file);
});
