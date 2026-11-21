#![no_main]
//! STL, OBJ, PLY, glTF and 3MF on hostile bytes: exav-render's mesh readers,
//! as @exav/viewer's model module runs them, with a small triangle budget so
//! that a run stays fast, and the figures of what they read (`Scene::stats`,
//! which the viewer asks for after it shows the model). The 3MF reader gets
//! the bytes as a ZIP package and as the XML of a model part (a mutation of a
//! package breaks its CRC-32 before the XML is reached). In the browser a
//! panic traps the wasm instance, so every one is a finding.
use exav_render::threemf::{self, Limits};
use exav_render::{gltf, obj, ply, stl};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        max_triangles: 200_000,
        max_part_bytes: 16 << 20,
        ..Limits::default()
    };
    for scene in [
        stl::read(data, 200_000).ok(),
        obj::read(data, 200_000).ok(),
        ply::read(data, 200_000).ok(),
        gltf::read(data, 200_000).ok(),
        threemf::read(data, &limits).ok(),
        threemf::read_model(data, &limits).ok(),
    ]
    .into_iter()
    .flatten()
    {
        // What the viewer relies on: whole triangles, in range, finite.
        for b in &scene.batches {
            assert_eq!(b.indices.len() % 3, 0);
            let vertices = (b.positions.len() / 3) as u32;
            assert!(b.indices.iter().all(|&i| i < vertices));
            assert!(b.positions.iter().all(|v| v.is_finite()));
        }
        // A point cloud (a PLY without faces): finite points within the box
        // and the budget, a colour for each or none.
        assert_eq!(scene.points.len() % 3, 0);
        assert!(scene.points.len() / 3 <= 200_000);
        assert!(scene.points.iter().all(|v| v.is_finite()));
        if let Some(colors) = &scene.point_colors {
            assert_eq!(colors.len(), scene.points.len());
        }
        if !scene.points.is_empty() {
            let [lo, hi] = scene.bounds.expect("bounds of the points");
            for p in scene.points.as_chunks::<3>().0 {
                assert!((0..3).all(|k| lo[k] <= p[k] && p[k] <= hi[k]));
            }
        }
        // The figures count the triangles drawn and those of no area.
        if let Some(s) = scene.stats() {
            assert_eq!(s.no_area, scene.undrawn.len());
            assert_eq!(s.triangles, scene.triangles() + s.no_area);
            assert!(s.area.is_finite());
        }
    }
});
