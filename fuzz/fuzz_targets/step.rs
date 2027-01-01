#![no_main]
//! STEP files on hostile bytes: the test that types a file as a model, and
//! exav-render's reader as @exav/viewer's model module runs it, with small
//! budgets so that a run stays fast. In the browser a panic traps the wasm
//! instance, so every one is a finding.
use exav_render::step;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = step::is_step_model(data);
    let limits = step::Limits {
        max_triangles: 200_000,
        max_parts: 1_000,
    };
    let _ = step::read(data, &limits);
});
