//! How much memory tessellating a drawing takes at its peak, per stroke, on
//! a drawing of 100,000 lines made here: the scene's lists, the buffers it
//! hands over, and what building those takes, but not a copy of the lists.

#![cfg(feature = "dwg")]

mod memory_common;

use exav_render::dwg::{Document, STROKE_BYTES};
use memory_common::{alone, held_by, peak_of};

#[test]
fn an_entity_takes_what_the_limits_count() {
    // The document is built with the other test held off, as a measure is.
    let _one = alone();
    let mut dxf = String::from("  0\nSECTION\n  2\nENTITIES\n");
    for _ in 0..100_000 {
        dxf.push_str("  0\nLINE\n 10\n0\n 20\n0\n 11\n1\n 21\n1\n");
    }
    dxf.push_str("  0\nENDSEC\n  0\nEOF\n");
    let (held, drawing) = held_by(|| exav_render::cad::read_dxf(dxf.as_bytes()).unwrap());
    // The allocator rounds each of an entity's strings up to a grain of its
    // own, which the counter does not see.
    let per_entity = held as u64 / 100_000 + 3 * 24;
    assert!(
        per_entity <= exav_render::cad::ENTITY_BYTES,
        "{per_entity} bytes per entity held"
    );
    drop(drawing);
}

#[test]
fn tessellating_takes_no_copy_of_the_scene() {
    let _one = alone();
    let mut dxf = String::from("  0\nSECTION\n  2\nENTITIES\n");
    for i in 0..100_000 {
        let (x, y) = ((i % 1000) as f64, (i / 1000) as f64);
        dxf.push_str(&format!(
            "  0\nLINE\n  8\n0\n 10\n{x}\n 20\n{y}\n 11\n{}\n 21\n{}\n",
            x + 0.5,
            y + 0.5
        ));
    }
    dxf.push_str("  0\nENDSEC\n  0\nEOF\n");
    let doc = Document::parse(dxf.as_bytes()).unwrap();
    drop(dxf);

    let (peak, d) = peak_of(|| doc.tessellate(None, None));
    let strokes = d.strokes.len() / STROKE_BYTES;
    assert_eq!(strokes, 100_000);
    let per_stroke = peak / strokes;
    // The scene's stroke (48 bytes, and a list's spare room), its encoding
    // (28) and an index or two; a copy of the strokes would add 48.
    assert!(
        per_stroke < 125,
        "{per_stroke} bytes per stroke at the peak"
    );
}
