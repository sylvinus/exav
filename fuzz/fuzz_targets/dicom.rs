#![no_main]
//! DICOM files on hostile bytes: the detection, the list of elements, and each
//! of the first frames decoded and drawn, as @exav/viewer's dicom module runs
//! them, with small budgets so that a run stays fast. In the browser a panic
//! traps the wasm instance, so every one is a finding.
use exav_fuzz_support::alloc::bounded;
use exav_render::dicom;
use libfuzzer_sys::fuzz_target;

/// The inflated set, a frame in its decoded and drawn forms, and some room.
const HELD: usize = 128 << 20;

fuzz_target!(|data: &[u8]| bounded(HELD, || run(data)));

fn run(data: &[u8]) {
    let _ = dicom::detect(data);
    let limits = dicom::Limits {
        max_inflated: 4 << 20,
        max_frame_bytes: 16 << 20,
        max_elements: 10_000,
        max_tags: 500,
    };
    let Ok(file) = dicom::Dicom::open(data.to_vec(), limits) else {
        return;
    };
    let _ = file.info_json();
    let _ = file.document();
    for index in 0..3 {
        if let Ok(frame) = file.frame(index) {
            let _ = file.render(&frame, index, None);
            let _ = file.render(&frame, index, Some((0.0, 1.0)));
        }
    }
}
