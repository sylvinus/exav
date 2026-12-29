#![no_main]
//! The WOFF2 reader, which @exav/viewer gives the font files a site serves. The
//! result is never larger than the bound, and a panic, a hang or an abort is a
//! finding.
use exav_fuzz_support::alloc::bounded;
use libfuzzer_sys::fuzz_target;

const MAX: u64 = 4 << 20;
/// The tables inflated, the font built from them, and some room.
const HELD: usize = 48 << 20;

fuzz_target!(|data: &[u8]| {
    if let Ok(font) = bounded(HELD, || exav_unpack::woff2::decode(data, MAX)) {
        assert!(font.len() as u64 <= MAX);
    }
});
