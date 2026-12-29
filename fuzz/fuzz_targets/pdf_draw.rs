#![no_main]
//! A PDF page into pixels, as `exav-render` and @exav/viewer draw it: the
//! first two pages, for the screen and for print, then their text and a search
//! in it. In the browser a panic traps the wasm instance, so every one is a
//! finding, the contained ones included, and so is a hang, an abort or memory
//! past a multiple of the limits.
//!
//! The file's last byte chooses the limits (`pdf_draw_check::limits`): the end
//! of line after `%%EOF` is the usual set. Seeds: those of `qr_drawn`. Run
//! with `-max_len=65536`.
use libfuzzer_sys::fuzz_target;

#[path = "pdf_draw_check.rs"]
mod pdf_draw_check;

fuzz_target!(|data: &[u8]| {
    let choice = data.last().map_or(0, |&b| b ^ b'\n');
    pdf_draw_check::check(data.to_vec(), pdf_draw_check::limits(choice));
});
