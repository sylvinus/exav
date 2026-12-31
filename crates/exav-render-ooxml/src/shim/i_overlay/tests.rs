use super::core::fill_rule::FillRule;
use super::float::simplify::SimplifyShape;
use super::mesh::float::outline::offset::OutlineOffset;
use super::mesh::float::style::{LineJoin, OutlineStyle};
use super::{Shape, signed_area};

fn bold(shape: Shape, distance: f32) -> Shape {
    let style = OutlineStyle::new(distance).line_join(LineJoin::Round(0.25));
    shape
        .simplify_shape(FillRule::NonZero)
        .outline(&style)
        .concat()
}

/// Counter-clockwise for y up.
fn square(x: f32, y: f32, side: f32) -> Vec<[f32; 2]> {
    vec![[x, y], [x + side, y], [x + side, y + side], [x, y + side]]
}

fn clockwise(x: f32, y: f32, side: f32) -> Vec<[f32; 2]> {
    let mut points = square(x, y, side);
    points.reverse();
    points
}

/// Winding number of the closed contours around a point.
fn winding(shape: &Shape, [px, py]: [f32; 2]) -> i32 {
    let mut winding = 0;
    for contour in shape {
        for (index, &[ax, ay]) in contour.iter().enumerate() {
            let [bx, by] = contour[(index + 1) % contour.len()];
            let side = (bx - ax) * (py - ay) - (px - ax) * (by - ay);
            if ay <= py && by > py && side > 0.0 {
                winding += 1;
            } else if ay > py && by <= py && side < 0.0 {
                winding -= 1;
            }
        }
    }
    winding
}

fn filled(shape: &Shape, x: f32, y: f32) -> bool {
    winding(shape, [x, y]) != 0
}

#[test]
fn ink_grows_and_corners_are_round() {
    let wide = bold(vec![square(0.0, 0.0, 100.0)], 10.0);
    assert_eq!(wide.len(), 1);
    // side^2 + perimeter * d + pi * d^2, less the little the chords cut off
    let area = signed_area(&wide[0]);
    assert!((14_300.0..14_315.0).contains(&area), "{area}");
    assert!(filled(&wide, -9.9, 50.0));
    assert!(!filled(&wide, -10.1, 50.0));
    assert!(filled(&wide, -6.9, -6.9));
    assert!(!filled(&wide, -7.2, -7.2));
}

#[test]
fn a_counter_shrinks_whichever_way_the_outlines_wind() {
    let cff = vec![square(0.0, 0.0, 300.0), clockwise(100.0, 100.0, 100.0)];
    let glyf = vec![clockwise(0.0, 0.0, 300.0), square(100.0, 100.0, 100.0)];
    for shape in [cff, glyf] {
        let wide = bold(shape, 10.0);
        assert!(signed_area(&wide[0]) > 0.0, "ink ends counter-clockwise");
        assert!(filled(&wide, -5.0, 150.0), "outside edge");
        assert!(filled(&wide, 105.0, 150.0), "into the counter");
        assert!(filled(&wide, 195.0, 195.0), "counter corner");
        assert!(!filled(&wide, 115.0, 150.0), "counter middle stays open");
        assert!(!filled(&wide, 150.0, 150.0));
    }
}

#[test]
fn a_counter_narrower_than_the_growth_fills() {
    let wide = bold(
        vec![square(0.0, 0.0, 300.0), clockwise(100.0, 100.0, 12.0)],
        10.0,
    );
    for x in [101.0, 106.0, 111.0] {
        for y in [101.0, 106.0, 111.0] {
            assert!(filled(&wide, x, y), "{x} {y}");
        }
    }
}

#[test]
fn a_concave_corner_leaves_no_hole() {
    let ell = vec![
        [0.0, 0.0],
        [200.0, 0.0],
        [200.0, 100.0],
        [100.0, 100.0],
        [100.0, 200.0],
        [0.0, 200.0],
    ];
    let wide = bold(vec![ell], 10.0);
    for x in [91.0, 99.0, 101.0, 109.0] {
        for y in [91.0, 99.0, 101.0, 109.0] {
            assert!(filled(&wide, x, y), "{x} {y}");
        }
    }
    assert!(!filled(&wide, 111.0, 111.0));
}

#[test]
fn a_lone_contour_drawn_the_other_way_round_still_grows() {
    let wide = bold(
        vec![square(0.0, 0.0, 100.0), clockwise(500.0, 0.0, 50.0)],
        10.0,
    );
    assert!(filled(&wide, -5.0, 50.0));
    assert!(filled(&wide, 495.0, 25.0));
    assert!(filled(&wide, 555.0, 25.0));
}

#[test]
fn degenerate_input_gives_nothing() {
    let line = vec![[0.0, 0.0], [5.0, 0.0], [5.0, 0.0], [0.0, 0.0]];
    assert!(bold(vec![line, vec![]], 10.0).is_empty());
    assert!(bold(vec![square(0.0, 0.0, 10.0)], f32::NAN).is_empty());
}
