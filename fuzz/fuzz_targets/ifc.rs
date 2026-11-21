#![no_main]
//! IFC and STL on hostile bytes: exav-render's STEP reader, IFC geometry
//! engine and STL reader, as @exav/viewer's model module runs them, with a
//! small triangle budget so that a run stays fast; and the opened IFC file
//! asked for the properties of the elements it drew and of its first
//! instances, as the viewer asks for each element tapped. In the browser a
//! panic traps the wasm instance, so every one is a finding.
use exav_render::{ifc, stl};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ifc::Limits {
        max_triangles: 200_000,
    };
    let scene = ifc::read(data, &limits);
    let _ = stl::read(data, 200_000);
    if let Ok(mut props) = ifc::open(data.to_vec()) {
        let ask = ifc::PropertyLimits { max_bytes: 65_536 };
        let drawn = scene.iter().flat_map(|s| s.elements.iter().map(|e| e.id));
        for id in drawn.take(8).chain(1..64) {
            let _ = props.element(id, &ask);
        }
    }
});
