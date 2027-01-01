use super::*;
use crate::shim::guard::{self, Reason};

fn white(width: u32, height: u32) -> Pixmap {
    let mut p = Pixmap::new(width, height).unwrap();
    p.fill(Color::WHITE);
    p
}

fn solid(r: u8, g: u8, b: u8, a: u8) -> Paint<'static> {
    let mut paint = Paint::default();
    paint.set_color(Color::from_rgba8(r, g, b, a));
    paint
}

fn black() -> Paint<'static> {
    solid(0, 0, 0, 255)
}

fn rect(x: f32, y: f32, w: f32, h: f32) -> Rect {
    Rect::from_xywh(x, y, w, h).unwrap()
}

fn id() -> Transform {
    Transform::identity()
}

/// The red channel of row `y`.
fn reds(p: &Pixmap, y: u32) -> Vec<u8> {
    (0..p.width())
        .map(|x| p.pixel(x, y).unwrap().red())
        .collect()
}

fn line(points: &[(f32, f32)]) -> Path {
    let mut b = PathBuilder::new();
    b.move_to(points[0].0, points[0].1);
    for &(x, y) in &points[1..] {
        b.line_to(x, y);
    }
    b.finish().unwrap()
}

#[test]
fn rectangle_edges() {
    let mut p = white(4, 1);
    p.fill_rect(rect(0.5, 0.0, 2.0, 1.0), &black(), id(), None);
    assert_eq!(reds(&p, 0), [127, 0, 127, 255]);
    let mut p = white(4, 1);
    let hard = Paint {
        anti_alias: false,
        ..black()
    };
    // Untransformed, both sides go down to whole pixels, as in tiny-skia.
    p.fill_rect(rect(1.6, 0.0, 2.3, 1.0), &hard, id(), None);
    assert_eq!(reds(&p, 0), [255, 0, 0, 255]);
    // Transformed, a pixel is in when its centre is.
    let mut p = white(4, 1);
    p.fill_rect(
        rect(1.6, 0.0, 2.3, 1.0),
        &hard,
        Transform::from_translate(0.0, 0.001),
        None,
    );
    assert_eq!(reds(&p, 0), [255, 255, 0, 0]);
}

#[test]
fn translucent_over_opaque() {
    let mut p = white(1, 1);
    p.fill_rect(rect(0.0, 0.0, 1.0, 1.0), &solid(255, 0, 0, 128), id(), None);
    assert_eq!(p.data(), [255, 127, 127, 255]);
}

#[test]
fn fill_rules() {
    let mut b = PathBuilder::new();
    b.push_rect(rect(0.0, 0.0, 9.0, 9.0));
    b.push_rect(rect(3.0, 3.0, 3.0, 3.0));
    let path = b.finish().unwrap();
    for (rule, middle) in [(FillRule::Winding, 0), (FillRule::EvenOdd, 255)] {
        let mut p = white(9, 9);
        p.fill_path(&path, &black(), rule, id(), None);
        assert_eq!(p.pixel(1, 1).unwrap().red(), 0);
        assert_eq!(p.pixel(4, 4).unwrap().red(), middle, "{rule:?}");
    }
}

#[test]
fn wide_stroke_and_hairline() {
    let across = line(&[(0.0, 4.0), (8.0, 4.0)]);
    let column = |p: &Pixmap| {
        (0..p.height())
            .map(|y| p.pixel(4, y).unwrap().red())
            .collect::<Vec<_>>()
    };
    let mut p = white(8, 8);
    let stroke = Stroke {
        width: 4.0,
        ..Stroke::default()
    };
    p.stroke_path(&across, &black(), &stroke, id(), None);
    assert_eq!(column(&p), [255, 255, 0, 0, 0, 0, 255, 255]);
    // Width 0 is one pixel; half a pixel is one pixel at half strength.
    let at_centre = line(&[(0.0, 4.5), (8.0, 4.5)]);
    for (width, ink) in [(0.0, 0), (0.5, 128)] {
        let mut p = white(8, 8);
        let stroke = Stroke {
            width,
            ..Stroke::default()
        };
        p.stroke_path(&at_centre, &black(), &stroke, id(), None);
        assert_eq!(
            column(&p),
            [255, 255, 255, 255, ink, 255, 255, 255],
            "{width}"
        );
    }
}

#[test]
fn dashes() {
    let across = line(&[(0.0, 1.0), (10.0, 1.0)]);
    let stroke = Stroke {
        width: 2.0,
        dash: StrokeDash::new(vec![3.0, 2.0], 1.0),
        ..Stroke::default()
    };
    let mut p = white(10, 2);
    p.stroke_path(&across, &black(), &stroke, id(), None);
    assert_eq!(reds(&p, 0), [0, 0, 255, 255, 0, 0, 0, 255, 255, 0]);
    // Past the cap on dashes there is no path, and nothing is drawn.
    let dash = StrokeDash::new(vec![1e-6, 1e-6], 0.0).unwrap();
    assert_eq!(across.dash(&dash, 1.0), None);
    // Dashes of no length draw their round caps.
    let dots = Stroke {
        width: 2.0,
        line_cap: LineCap::Round,
        dash: StrokeDash::new(vec![0.0, 4.0], 0.0),
        ..Stroke::default()
    };
    let mut p = white(10, 2);
    p.stroke_path(
        &line(&[(2.0, 1.0), (10.0, 1.0)]),
        &black(),
        &dots,
        id(),
        None,
    );
    assert!(p.pixel(1, 0).unwrap().red() < 100);
    assert_eq!(p.pixel(4, 0).unwrap().red(), 255);
    assert!(p.pixel(5, 0).unwrap().red() < 100);
}

fn ramp(stops: &[(f32, u8)]) -> Vec<GradientStop> {
    stops
        .iter()
        .map(|&(at, v)| GradientStop::new(at, Color::from_rgba8(v, v, v, 255)))
        .collect()
}

#[test]
fn linear_gradient_and_spread() {
    let fill = |mode, stops: &[(f32, u8)]| {
        let shader = LinearGradient::new(
            Point::from_xy(0.0, 0.0),
            Point::from_xy(4.0, 0.0),
            ramp(stops),
            mode,
            id(),
        )
        .unwrap();
        let paint = Paint {
            shader,
            ..Paint::default()
        };
        let mut p = white(8, 1);
        p.fill_rect(rect(0.0, 0.0, 8.0, 1.0), &paint, id(), None);
        reds(&p, 0)
    };
    let plain: &[(f32, u8)] = &[(0.0, 0), (1.0, 255)];
    assert_eq!(
        fill(SpreadMode::Pad, plain),
        [32, 96, 159, 223, 255, 255, 255, 255]
    );
    assert_eq!(
        fill(SpreadMode::Repeat, plain),
        [32, 96, 159, 223, 32, 96, 159, 223]
    );
    assert_eq!(
        fill(SpreadMode::Reflect, plain),
        [32, 96, 159, 223, 223, 159, 96, 32]
    );
    // Three stops, the middle one a jump.
    let three: &[(f32, u8)] = &[(0.0, 0), (0.5, 0), (0.5, 200), (1.0, 200)];
    assert_eq!(fill(SpreadMode::Pad, three)[..4], [0, 0, 200, 200]);
}

#[test]
fn radial_gradient() {
    let fill = |start: (f32, f32), r0: f32, end: (f32, f32), r1: f32| {
        let shader = RadialGradient::new(
            Point::from_xy(start.0, start.1),
            r0,
            Point::from_xy(end.0, end.1),
            r1,
            ramp(&[(0.0, 0), (1.0, 200)]),
            SpreadMode::Pad,
            id(),
        )
        .unwrap();
        let paint = Paint {
            shader,
            ..Paint::default()
        };
        let mut p = white(8, 1);
        p.fill_rect(rect(0.0, 0.0, 8.0, 1.0), &paint, id(), None);
        reds(&p, 0)
    };
    // Around (0, 0.5) with radius 4: t is the distance over 4.
    assert_eq!(
        fill((0.0, 0.5), 0.0, (0.0, 0.5), 4.0)[..4],
        [25, 75, 125, 175]
    );
    // Circles of radius 1 and 3 about (0, 0.5): t = (d - 1) / 2.
    assert_eq!(
        fill((0.0, 0.5), 1.0, (0.0, 0.5), 3.0)[..4],
        [0, 50, 150, 200]
    );
    // A focus away from the centre: the colour there is the first.
    let focal = fill((2.5, 0.5), 0.0, (4.0, 0.5), 4.0);
    assert_eq!(focal[2], 0);
    assert_eq!((focal[0], focal[5]), (160, 109));
}

fn pair() -> Pixmap {
    let mut p = Pixmap::new(2, 1).unwrap();
    p.pixels_mut()[0] = ColorU8::from_rgba(0, 0, 0, 255).premultiply();
    p.pixels_mut()[1] = ColorU8::from_rgba(200, 0, 0, 255).premultiply();
    p
}

#[test]
fn pattern_filters_and_spread() {
    let source = pair();
    let fill = |spread, quality| {
        let paint = Paint {
            shader: Pattern::new(
                source.as_ref(),
                spread,
                quality,
                1.0,
                Transform::from_scale(4.0, 1.0),
            ),
            ..Paint::default()
        };
        let mut p = white(16, 1);
        p.fill_rect(rect(0.0, 0.0, 16.0, 1.0), &paint, id(), None);
        reds(&p, 0)
    };
    let n = FilterQuality::Nearest;
    assert_eq!(
        fill(SpreadMode::Pad, n)[..12],
        [0, 0, 0, 0, 200, 200, 200, 200, 200, 200, 200, 200]
    );
    assert_eq!(
        fill(SpreadMode::Repeat, n)[8..],
        [0, 0, 0, 0, 200, 200, 200, 200]
    );
    assert_eq!(
        fill(SpreadMode::Reflect, n)[8..],
        [200, 200, 200, 200, 0, 0, 0, 0]
    );
    assert_eq!(
        fill(SpreadMode::Pad, FilterQuality::Bilinear)[..8],
        [0, 0, 25, 75, 125, 175, 200, 200]
    );
    assert_eq!(
        fill(SpreadMode::Pad, FilterQuality::Bicubic)[..8],
        [0, 1, 27, 73, 127, 173, 199, 207]
    );
    // Left of where the picture is placed, where its coordinates are negative.
    let paint = Paint {
        shader: Pattern::new(
            source.as_ref(),
            SpreadMode::Repeat,
            FilterQuality::Bilinear,
            1.0,
            Transform::from_row(4.0, 0.0, 0.0, 1.0, 8.0, 0.0),
        ),
        ..Paint::default()
    };
    let mut p = white(4, 1);
    p.fill_rect(rect(0.0, 0.0, 4.0, 1.0), &paint, id(), None);
    assert_eq!(reds(&p, 0), [75, 25, 25, 75]);
}

#[test]
fn draw_pixmap_places_and_fades() {
    let source = pair();
    let mut p = white(5, 2);
    let paint = PixmapPaint {
        opacity: 0.5,
        ..PixmapPaint::default()
    };
    p.draw_pixmap(1, 1, source.as_ref(), &paint, id(), None);
    assert_eq!(reds(&p, 0), [255; 5]);
    assert_eq!(reds(&p, 1), [255, 127, 227, 255, 255]);
    let mut p = white(8, 1);
    let turned = Transform::from_row(2.0, 0.0, 0.0, 1.0, 2.0, 0.0);
    p.draw_pixmap(0, 0, source.as_ref(), &PixmapPaint::default(), turned, None);
    assert_eq!(reds(&p, 0), [255, 255, 0, 0, 200, 200, 255, 255]);
}

#[test]
fn masks_add_intersect_and_clip() {
    let mut mask = Mask::new(4, 1).unwrap();
    let half = PathBuilder::from_rect(rect(0.0, 0.0, 2.5, 1.0));
    mask.fill_path(&half, FillRule::Winding, true, id());
    assert_eq!(mask.data(), [255, 255, 128, 0]);
    mask.fill_path(&half, FillRule::Winding, true, id());
    assert_eq!(mask.data(), [255, 255, 192, 0]);
    mask.intersect_path(
        &PathBuilder::from_rect(rect(1.0, 0.0, 3.0, 1.0)),
        FillRule::Winding,
        true,
        id(),
    );
    assert_eq!(mask.data(), [0, 255, 192, 0]);
    let mut p = white(4, 1);
    p.fill_rect(rect(0.0, 0.0, 4.0, 1.0), &black(), id(), Some(&mask));
    assert_eq!(reds(&p, 0), [255, 0, 63, 255]);
    // A mask of another size draws nothing.
    let mut p = white(3, 1);
    p.fill_rect(rect(0.0, 0.0, 3.0, 1.0), &black(), id(), Some(&mask));
    assert_eq!(reds(&p, 0), [255; 3]);
}

#[test]
fn paths_larger_than_a_tile() {
    let (width, height) = (5000, 1500);
    // A triangle, so that no tile looks like another.
    let path = line(&[(1.0, 1.0), (4999.0, 1.0), (1.0, 1499.0), (1.0, 1.0)]);
    let inside = [
        (2, 2),
        (2047, 700),
        (2048, 700),
        (4500, 100),
        (4096, 10),
        (100, 1400),
    ];
    let outside = [(0, 0), (2048, 1024), (4500, 1000), (4999, 1499)];
    let mut p = white(width, height);
    p.fill_path(&path, &black(), FillRule::Winding, id(), None);
    let mut mask = Mask::new(width, height).unwrap();
    mask.data_mut().fill(255);
    mask.intersect_path(&path, FillRule::Winding, true, id());
    for (points, red, held) in [(&inside[..], 0, 255), (&outside[..], 255, 0)] {
        for &(x, y) in points {
            assert_eq!(p.pixel(x, y).unwrap().red(), red, "{x} {y}");
            assert_eq!(mask.data()[(y * width + x) as usize], held, "{x} {y}");
        }
    }
}

#[test]
fn far_and_endless_coordinates() {
    // Triangles reaching far past the surface, which they cover in part.
    for far in [1e7_f32, 1e20, 1e38] {
        let mut b = PathBuilder::new();
        b.move_to(-far, 4.0);
        b.quad_to(0.0, -far, far, 4.0);
        b.line_to(0.0, far);
        b.close();
        let path = b.finish().unwrap();
        let mut p = white(8, 8);
        p.fill_path(&path, &black(), FillRule::Winding, id(), None);
        assert_eq!(p.pixel(4, 6).unwrap().red(), 0, "{far}");
        let stroke = Stroke {
            width: 2.0,
            ..Stroke::default()
        };
        p.stroke_path(&path, &black(), &stroke, id(), None);
        p.stroke_path(
            &path,
            &black(),
            &stroke,
            Transform::from_scale(far, far),
            None,
        );
    }
}

#[test]
fn a_path_of_long_lines_is_drawn_in_bands_or_left_out() {
    // 6,000 runs across 1,000 columns: about 2 M squares in 256 rows.
    let zigzag = |runs: u32, rows: f32| {
        let mut b = PathBuilder::new();
        b.move_to(0.0, 0.0);
        for i in 0..runs {
            b.line_to(
                if i % 2 == 0 { 1000.0 } else { 0.0 },
                rows * (i + 1) as f32 / runs as f32,
            );
        }
        b.line_to(0.0, rows);
        b.close();
        b.finish().unwrap()
    };
    let mut p = white(1000, 256);
    assert!(!partial(|| {
        p.fill_path(
            &zigzag(30_000, 256.0),
            &black(),
            FillRule::Winding,
            id(),
            None,
        );
    }));
    // Both bands are drawn.
    assert!(reds(&p, 20)[500] < 255 && reds(&p, 235)[500] < 255);
    // The same 30,000 runs within four rows cannot be cut apart.
    let mut p = white(1000, 8);
    assert!(partial(|| {
        p.fill_path(
            &zigzag(30_000, 4.0),
            &black(),
            FillRule::Winding,
            id(),
            None,
        );
    }));
    assert_eq!(reds(&p, 1), [255; 1000]);
    // The strips are charged to the page's memory.
    let limits = guard::Limits {
        page_memory: Some(1 << 20),
        ..guard::Limits::OFF
    };
    let mut p = white(1000, 256);
    let (_, report) = guard::file(limits, || {
        guard::page(|| {
            p.fill_path(
                &zigzag(30_000, 256.0),
                &black(),
                FillRule::Winding,
                id(),
                None,
            );
        })
    });
    assert!(report.is_partial());
    assert_eq!(reds(&p, 20)[500], 255);
}

/// Whether `run` left something out.
fn partial(run: impl FnOnce()) -> bool {
    guard::file(guard::Limits::default(), run).1.is_partial()
}

#[test]
fn the_limits_of_a_path_are_settings() {
    let reasons = |limits, run: &dyn Fn()| {
        let (_, report) = guard::file(limits, run);
        report.reasons().collect::<Vec<_>>()
    };
    let squares = |path_squares| guard::Limits {
        path_squares,
        ..guard::Limits::OFF
    };
    let slope = line(&[(1.0, 1.0), (59.0, 1.0), (1.0, 7.0), (1.0, 1.0)]);
    let fill = || white(60, 8).fill_path(&slope, &black(), FillRule::Winding, id(), None);
    assert_eq!(reasons(squares(Some(4)), &fill), [Reason::PathSquares]);
    assert_eq!(reasons(squares(None), &fill), []);

    let dashes = |path_dashes| guard::Limits {
        path_dashes,
        ..guard::Limits::OFF
    };
    let dashed = Stroke {
        width: 2.0,
        dash: StrokeDash::new(vec![3.0, 3.0], 0.0),
        ..Stroke::default()
    };
    let long = line(&[(0.0, 5.0), (60.0, 5.0)]);
    let stroke = || white(60, 10).stroke_path(&long, &black(), &dashed, id(), None);
    assert_eq!(reasons(dashes(Some(4)), &stroke), [Reason::PathDashes]);
    assert_eq!(reasons(dashes(None), &stroke), []);
    // The other way of cutting, used by the copied code.
    let cut = || drop(long.dash(dashed.dash.as_ref().unwrap(), 1.0));
    assert_eq!(reasons(dashes(Some(4)), &cut), [Reason::PathDashes]);
    assert_eq!(reasons(dashes(None), &cut), []);
}

#[test]
fn a_curve_longer_than_can_be_searched_is_dashed() {
    let mut b = PathBuilder::new();
    b.move_to(0.0, 5.0);
    b.quad_to(5e14, 1e15, 1e15, 5.0);
    b.cubic_to(1e38, -1e38, -1e38, 1e38, 30.0, 5.0);
    let long = b.finish().unwrap();
    let dash = StrokeDash::new(vec![1e14, 1e14], 0.0);
    guard::file(guard::Limits::OFF, || {
        let quad = {
            let mut b = PathBuilder::new();
            b.move_to(0.0, 5.0);
            b.quad_to(5e14, 1e15, 1e15, 5.0);
            b.finish().unwrap()
        };
        // About 1.5e15 long.
        let cut = quad.dash(dash.as_ref().unwrap(), 1.0).unwrap();
        let moves = |p: &Path| {
            p.segments()
                .filter(|s| matches!(s, PathSegment::MoveTo(_)))
                .count()
        };
        assert!((6..=9).contains(&moves(&cut)), "{}", moves(&cut));
    });
    let dashed = Stroke {
        width: 2.0,
        dash,
        ..Stroke::default()
    };
    guard::file(guard::Limits::default(), || {
        white(60, 10).stroke_path(&long, &black(), &dashed, id(), None);
    });
}

#[test]
fn painted_pixels_are_work() {
    let mut p = white(100, 100);
    let mut used = |side: f32| {
        guard::file(guard::Limits::OFF, || {
            p.fill_rect(rect(0.0, 0.0, side, side), &black(), id(), None);
        })
        .1
        .work
    };
    assert_eq!((used(10.0), used(80.0)), (13, 801));
    let surface = |run: fn()| guard::file(guard::Limits::OFF, run).1.work;
    assert_eq!(surface(|| drop(Pixmap::new(80, 80))), 801);
    assert_eq!(surface(|| drop(Mask::new(80, 80))), 801);
}

#[test]
fn a_path_is_work_by_its_lines_and_what_they_cross() {
    let used = |to: f32| {
        let slope = line(&[(1.0, 1.0), (to, 1.0), (1.0, 7.0), (1.0, 1.0)]);
        let mut p = white(1000, 8);
        guard::file(guard::Limits::OFF, || {
            p.fill_path(&slope, &black(), FillRule::Winding, id(), None);
        })
        .1
        .work
    };
    assert!(used(900.0) > 5 * used(90.0));
}

#[test]
fn only_the_dashes_in_sight_are_counted() {
    let dashed = Stroke {
        width: 2.0,
        dash: StrokeDash::new(vec![3.0, 3.0], 0.0),
        ..Stroke::default()
    };
    let line = |to: f32| {
        let mut b = PathBuilder::new();
        b.move_to(0.0, 5.0);
        b.line_to(to, 5.0);
        b.finish().unwrap()
    };
    // Cut with no surface in view, 100,000 dashes are the most.
    let dash = dashed.dash.as_ref().unwrap();
    assert!(!partial(|| assert!(
        line(599_000.0).dash(dash, 1.0).is_some()
    )));
    assert!(partial(|| assert!(
        line(601_000.0).dash(dash, 1.0).is_none()
    )));
    // 500,000 dashes, a few of them in sight.
    let mut p = white(60, 10);
    assert!(!partial(|| {
        p.stroke_path(&line(3_000_000.0), &black(), &dashed, id(), None);
    }));
    assert_eq!(reds(&p, 5)[..9], [0, 0, 0, 255, 255, 255, 0, 0, 0]);
    // Far more than are looked through: what was found is drawn, and told.
    // `kurbo` holds the first dash of a line back until its end.
    let mut p = white(60, 10);
    assert!(partial(|| {
        p.stroke_path(&line(1e12), &black(), &dashed, id(), None);
    }));
    assert_eq!(reds(&p, 5)[6..12], [0, 0, 0, 255, 255, 255]);
}

#[test]
fn the_curves_of_a_far_path_share_their_lines() {
    let mut b = PathBuilder::new();
    b.move_to(0.0, 0.0);
    b.line_to(3_000_000.0, 0.0);
    for i in 0..1000 {
        let x = i as f32;
        b.quad_to(x, 10.0, x + 1.0, 0.0);
    }
    let outline = b.finish().unwrap().stroke(&Stroke::default(), 1.0).unwrap();
    // Two sides of at most 65 lines for each of the 1,000 curves.
    assert!(outline.len() < 200_000, "{}", outline.len());
}

#[test]
fn an_edge_a_rounding_error_off_a_column_covers_no_more() {
    // 23 by 147 px, the left side all but upright.
    let mut b = PathBuilder::new();
    b.move_to(19.9998, 3.0);
    b.line_to(43.0, 3.0);
    b.line_to(42.999_996, 150.0);
    b.line_to(19.9998, 150.000_02);
    b.close();
    let mut p = white(60, 160);
    let skew = Transform::from_row(1.0, 1e-8, 1e-8, 1.0, 0.0, 0.0);
    p.fill_path(
        &b.finish().unwrap(),
        &black(),
        FillRule::Winding,
        skew,
        None,
    );
    let covered: u32 = p.pixels().iter().map(|c| 255 - u32::from(c.red())).sum();
    let px = covered / 255;
    assert!((3375..=3387).contains(&px), "{px}");
}

#[test]
fn what_cannot_be_made() {
    assert!(Pixmap::new(0, 1).is_none());
    assert!(Pixmap::new(1 << 30, 1).is_none());
    assert!(Pixmap::new(u32::MAX / 8, u32::MAX).is_none());
    assert!(Mask::new(1, 0).is_none());
    assert!(IntSize::from_wh(0, 1).is_none());
    assert!(Rect::from_xywh(0.0, 0.0, -1.0, 1.0).is_none());
    assert!(Rect::from_xywh(f32::NAN, 0.0, 1.0, 1.0).is_none());
    assert!(Color::from_rgba(1.5, 0.0, 0.0, 1.0).is_none());
    assert!(StrokeDash::new(vec![1.0], 0.0).is_none());
    assert!(StrokeDash::new(vec![0.0, 0.0], 0.0).is_none());
    let mut lone = PathBuilder::new();
    lone.move_to(1.0, 1.0);
    assert!(lone.finish().is_none());
    let mut endless = PathBuilder::new();
    endless.move_to(0.0, 0.0);
    endless.line_to(f32::INFINITY, 0.0);
    assert!(endless.finish().is_none());
    // Transforms with nothing finite in them draw nothing.
    let mut p = white(2, 2);
    let bad = Transform::from_scale(f32::NAN, f32::INFINITY);
    p.fill_rect(rect(0.0, 0.0, 2.0, 2.0), &black(), bad, None);
    p.fill_path(
        &PathBuilder::from_circle(1.0, 1.0, 1.0).unwrap(),
        &black(),
        FillRule::Winding,
        bad,
        None,
    );
    assert_eq!(p, white(2, 2));
}
