//! The STL reader against `tests/fixtures/stl/make.py`'s files: facets
//! counted, extents, enclosed volume, the two colour conventions, binary
//! files whose header says "solid", and damaged counts.

mod mesh_common;

use std::fmt::Write as _;
use std::path::Path;

use exav_render::stl::read;
use mesh_common::*;
use serde_json::Value;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/stl");

#[test]
fn every_fixture_reads_as_written() {
    let text = std::fs::read_to_string(Path::new(DIR).join("expected.json")).unwrap();
    let expected: Value = serde_json::from_str(&text).unwrap();
    for (file, e) in expected.as_object().unwrap() {
        let bytes = std::fs::read(Path::new(DIR).join(file)).unwrap();
        let s = read(&bytes, usize::MAX).unwrap_or_else(|err| panic!("{file}: {err}"));
        assert_eq!(
            s.triangles() as u64,
            e["triangles"].as_u64().unwrap(),
            "{file}"
        );
        assert_eq!(
            s.warnings.damaged,
            e.get("damaged").is_some_and(|d| d.as_bool().unwrap()),
            "{file}"
        );
        let b = s.batches.first().expect("one batch");
        if let (Some(lo), Some(hi)) = (e.get("min"), e.get("max")) {
            let bounds = s.bounds.unwrap();
            for k in 0..3 {
                assert_eq!(bounds[0][k] as f64, lo[k].as_f64().unwrap(), "{file}");
                assert_eq!(bounds[1][k] as f64, hi[k].as_f64().unwrap(), "{file}");
            }
        }
        if let Some(v) = e.get("volume") {
            let p = |i: u32| {
                let k = i as usize * 3;
                [
                    b.positions[k] as f64,
                    b.positions[k + 1] as f64,
                    b.positions[k + 2] as f64,
                ]
            };
            let volume: f64 = b
                .indices
                .as_chunks::<3>()
                .0
                .iter()
                .map(|t| {
                    let (a, bb, c) = (p(t[0]), p(t[1]), p(t[2]));
                    (a[0] * (bb[1] * c[2] - bb[2] * c[1])
                        + a[1] * (bb[2] * c[0] - bb[0] * c[2])
                        + a[2] * (bb[0] * c[1] - bb[1] * c[0]))
                        / 6.0
                })
                .sum();
            assert!(
                (volume - v.as_f64().unwrap()).abs() < 1e-9,
                "{file}: {volume}"
            );
            // Shaded flat, outward: each normal points away from the centre.
            for t in b.indices.as_chunks::<3>().0 {
                let k = t[0] as usize * 3;
                let n = [
                    b.normals[k] as f64,
                    b.normals[k + 1] as f64,
                    b.normals[k + 2] as f64,
                ];
                let c = p(t[0]);
                let out = (c[0] - 2.0) * n[0] + (c[1] - 2.5) * n[1] + (c[2] - 3.0) * n[2];
                assert!(out > 0.0, "{file}");
            }
        }
        match e.get("colors").and_then(Value::as_object) {
            Some(colors) => {
                let c = b
                    .colors
                    .as_ref()
                    .unwrap_or_else(|| panic!("{file}: no colours"));
                for (facet, rgb) in colors {
                    let k = facet.parse::<usize>().unwrap() * 9;
                    let want: Vec<u8> = rgb
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_u64().unwrap() as u8)
                        .collect();
                    assert_eq!(&c[k..k + 3], &want[..], "{file} facet {facet}");
                }
            }
            None => assert!(b.colors.is_none(), "{file}: colours"),
        }
    }
}

/// The unit cube as an ASCII STL.
fn ascii_cube() -> String {
    let mut s = String::from("solid cube\n");
    for q in CUBE_QUADS {
        for t in [[q[0], q[1], q[2]], [q[0], q[2], q[3]]] {
            s.push_str("facet normal 0 0 0\nouter loop\n");
            for i in t {
                writeln!(s, "vertex {} {} {}", CUBE[i][0], CUBE[i][1], CUBE[i][2]).unwrap();
            }
            s.push_str("endloop\nendfacet\n");
        }
    }
    s.push_str("endsolid cube\n");
    s
}

#[test]
fn a_cube_is_measured_and_a_part_of_it_is_marked_partial() {
    let s = read(ascii_cube().as_bytes(), usize::MAX).unwrap();
    let m = s.stats().expect("figures");
    assert_eq!((m.triangles, m.vertices, m.shells), (12, 8, 1));
    assert!(m.closed() && !m.partial);
    assert_near(m.volume.unwrap(), 1.0, "volume");
    assert_near(m.area, 6.0, "area");
    // Six facets are what is drawn, and the figures are theirs.
    let s = read(ascii_cube().as_bytes(), 6).unwrap();
    let m = s.stats().expect("figures");
    assert_eq!(m.triangles, 6);
    assert!(m.partial);
    assert_eq!(m.volume, None);
    assert!(m.open_edges > 0);
}

fn ascii_of(points: &[P], faces: &[[usize; 3]]) -> Vec<u8> {
    let mut s = String::from("solid q\n");
    for f in faces {
        s.push_str("facet normal 0 0 0\nouter loop\n");
        for &i in f {
            let p = points[i];
            writeln!(s, "vertex {} {} {}", p[0], p[1], p[2]).unwrap();
        }
        s.push_str("endloop\nendfacet\n");
    }
    s.into_bytes()
}

fn binary_of(points: &[P], faces: &[[usize; 3]]) -> Vec<u8> {
    let mut b = vec![b' '; 80];
    b.extend_from_slice(&(faces.len() as u32).to_le_bytes());
    for f in faces {
        b.extend_from_slice(&[0; 12]);
        for &i in f {
            for v in points[i] {
                b.extend_from_slice(&(v as f32).to_le_bytes());
            }
        }
        b.extend_from_slice(&[0, 0]);
    }
    b
}

#[test]
fn a_facet_of_no_area_is_not_drawn_but_closes_the_crack_it_lies_on() {
    for encode in [ascii_of, binary_of] {
        let read_with =
            |sliver| read(&encode(&CRACKED, &cracked_faces(sliver)), usize::MAX).unwrap();
        assert_the_sliver_closes_the_crack(&read_with(false), &read_with(true));
    }
}

#[test]
fn facets_of_no_area_count_against_the_budget() {
    // One triangle and five of no area (a corner twice).
    let mut faces = vec![[0, 1, 2]];
    faces.extend([[0, 0, 1]; 5]);
    for encode in [ascii_of, binary_of] {
        let s = read(&encode(&CRACKED, &faces), 3).unwrap();
        assert_eq!(s.triangles() + s.undrawn.len(), 3);
        assert_eq!(s.warnings.truncated, 1);
        let s = read(&encode(&CRACKED, &faces), 6).unwrap();
        assert_eq!((s.triangles(), s.undrawn.len()), (1, 5));
        assert_eq!(s.warnings.truncated, 0);
    }
}

#[test]
fn the_demo_house_reads() {
    // The viewer's browser tests open the same file (see the viewer's framing.test.ts).
    let bytes = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/viewer/house.stl"
    ))
    .unwrap();
    let s = read(&bytes, usize::MAX).unwrap();
    assert!(s.triangles() > 0);
    assert!(!s.warnings.damaged);
}
