#![no_main]
//! Electronic invoices on hostile bytes: the test that types a file as one, and
//! exav-render's reader as @exav/viewer's invoice module runs it, with small
//! budgets so that a run stays fast. In the browser a panic traps the wasm
//! instance, so every one is a finding.
use exav_fuzz_support::alloc::bounded;
use exav_render::invoice;
use libfuzzer_sys::fuzz_target;

/// Three times the reader's memory limit, and some room.
const HELD: usize = 80 << 20;

fuzz_target!(|data: &[u8]| bounded(HELD, || run(data)));

fn run(data: &[u8]) {
    let _ = invoice::is_invoice(data);
    let limits = invoice::Limits {
        max_bytes: 1 << 20,
        max_memory: 16 << 20,
    };
    if let Ok(page) = invoice::read(data, &limits) {
        let _ = page.to_json();
    }
}
