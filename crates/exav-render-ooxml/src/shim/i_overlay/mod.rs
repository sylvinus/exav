//! The part of `i_overlay`'s API that synthetic bold calls, over a plain
//! polygon offset.
//!
//! Nothing is unioned: [`simplify_shape`](float::simplify::SimplifyShape) keeps
//! the contours as they are, and
//! [`outline`](mesh::float::outline::offset::OutlineOffset) returns one widened
//! contour per input contour. The result is meant to be filled with the
//! non-zero rule only: it can cross itself and overlap.

/// Contours of one shape.
pub type Shape = Vec<Vec<[f32; 2]>>;

pub mod core {
    pub mod fill_rule {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum FillRule {
            NonZero,
        }
    }
}

pub mod float {
    pub mod simplify {
        use super::super::Shape;
        use super::super::core::fill_rule::FillRule;

        pub trait SimplifyShape {
            fn simplify_shape(&self, rule: FillRule) -> Vec<Shape>;
        }

        impl SimplifyShape for Shape {
            fn simplify_shape(&self, _rule: FillRule) -> Vec<Shape> {
                vec![self.clone()]
            }
        }
    }
}

pub mod mesh {
    pub mod float {
        pub mod style {
            /// Join at a convex corner: an arc cut in steps of this many radians.
            #[derive(Clone, Copy, Debug)]
            pub enum LineJoin {
                Round(f32),
            }

            #[derive(Clone, Copy, Debug)]
            pub struct OutlineStyle {
                pub(crate) offset: f32,
                pub(crate) step: f32,
            }

            impl OutlineStyle {
                pub fn new(offset: f32) -> Self {
                    Self { offset, step: 0.25 }
                }

                pub fn line_join(mut self, join: LineJoin) -> Self {
                    let LineJoin::Round(step) = join;
                    self.step = step;
                    self
                }
            }
        }

        pub mod outline {
            pub mod offset {
                use super::super::super::super::{Shape, widen};
                use super::super::style::OutlineStyle;

                pub trait OutlineOffset {
                    fn outline(&self, style: &OutlineStyle) -> Vec<Shape>;
                }

                impl OutlineOffset for Vec<Shape> {
                    fn outline(&self, style: &OutlineStyle) -> Vec<Shape> {
                        self.iter()
                            .map(|shape| widen(shape, style.offset, style.step))
                            .collect()
                    }
                }
            }
        }
    }
}

/// Moves every contour of a glyph `distance` away from its ink. The output
/// winds counter-clockwise around ink (y up), clockwise around counters.
fn widen(shape: &[Vec<[f32; 2]>], distance: f32, step: f32) -> Shape {
    // Also rejects NaN.
    if !(distance > 0.0 && step > 0.0) {
        return Vec::new();
    }
    let mut contours: Vec<Vec<[f32; 2]>> = shape
        .iter()
        .map(|contour| {
            let mut points = contour.clone();
            points.dedup();
            while points.len() > 1 && points.first() == points.last() {
                points.pop();
            }
            points
        })
        .filter(|points| points.len() >= 3)
        .collect();
    let mut areas: Vec<f64> = contours.iter().map(|c| signed_area(c)).collect();
    // Outer contours enclose more than counters do, so the total has the sign
    // of the outer ones: clockwise for `glyf`, counter-clockwise for CFF.
    if areas.iter().sum::<f64>() < 0.0 {
        contours.iter_mut().for_each(|c| c.reverse());
        areas.iter_mut().for_each(|a| *a = -*a);
    }
    // A clockwise contour is a counter only if something can surround it; alone,
    // it is ink drawn the other way round, and has to grow too.
    let boxes: Vec<[f32; 4]> = contours.iter().map(|c| bounds(c)).collect();
    for (index, contour) in contours.iter_mut().enumerate() {
        let inner = boxes[index];
        if areas[index] < 0.0
            && !boxes.iter().enumerate().any(|(other, outer)| {
                other != index
                    && outer[0] <= inner[0]
                    && outer[1] <= inner[1]
                    && outer[2] >= inner[2]
                    && outer[3] >= inner[3]
            })
        {
            contour.reverse();
        }
    }
    contours
        .iter()
        .map(|c| offset_right(c, distance, step))
        .collect()
}

/// The closed polygon moved to the right of its direction of travel.
///
/// A corner that opens a gap gets an arc. Where the moved edges cross, they are
/// cut at the crossing; if an edge is too short for that, the contour goes back
/// through the corner instead, and the loop this makes is filled under
/// non-zero.
fn offset_right(points: &[[f32; 2]], distance: f32, step: f32) -> Vec<[f32; 2]> {
    let count = points.len();
    let edge = |from: usize| {
        let [ax, ay] = points[from % count];
        let [bx, by] = points[(from + 1) % count];
        let length = (bx - ax).hypot(by - ay);
        ([(bx - ax) / length, (by - ay) / length], length)
    };
    let mut out = Vec::with_capacity(count * 2);
    let (mut before, mut before_length) = edge(count - 1);
    for (index, &[x, y]) in points.iter().enumerate() {
        let (after, after_length) = edge(index);
        let cross = before[0] * after[1] - before[1] * after[0];
        let dot = before[0] * after[0] + before[1] * after[1];
        // Right-hand normal of a direction (dx, dy) is (dy, -dx).
        let from = [before[1], -before[0]];
        let to = [after[1], -after[0]];
        let at = |n: [f32; 2]| [x + n[0] * distance, y + n[1] * distance];
        // What the crossing of the moved edges takes off each of them. Half
        // an edge at most, so that its two ends cannot pass each other.
        let cut = distance * -cross / (1.0 + dot);
        if cross.abs() < 1e-6 && dot > 0.0 {
            out.push(at(from));
        } else if cross < 0.0 && cut <= 0.5 * before_length.min(after_length) {
            let scale = 1.0 / (1.0 + dot);
            out.push(at([(from[0] + to[0]) * scale, (from[1] + to[1]) * scale]));
        } else if cross >= 0.0 || (cross > -1e-6 && dot < 0.0) {
            // A gap, or the tip of a spike.
            out.push(at(from));
            let turn = cross.abs().atan2(dot);
            // `turn` is at most pi, and `step` a fixed angle of the caller's.
            let steps = (turn / step).ceil().clamp(1.0, 64.0) as u32;
            let (sin, cos) = (turn / steps as f32).sin_cos();
            let mut normal = from;
            for _ in 1..steps {
                normal = [
                    normal[0] * cos - normal[1] * sin,
                    normal[0] * sin + normal[1] * cos,
                ];
                out.push(at(normal));
            }
            out.push(at(to));
        } else {
            out.push(at(from));
            out.push([x, y]);
            out.push(at(to));
        }
        (before, before_length) = (after, after_length);
    }
    out
}

fn signed_area(points: &[[f32; 2]]) -> f64 {
    let mut area = 0.0;
    for (index, a) in points.iter().enumerate() {
        let b = points[(index + 1) % points.len()];
        area += f64::from(a[0]) * f64::from(b[1]) - f64::from(b[0]) * f64::from(a[1]);
    }
    0.5 * area
}

/// `[min x, min y, max x, max y]`.
fn bounds(points: &[[f32; 2]]) -> [f32; 4] {
    points.iter().fold(
        [f32::MAX, f32::MAX, f32::MIN, f32::MIN],
        |[x0, y0, x1, y1], &[x, y]| [x0.min(x), y0.min(y), x1.max(x), y1.max(y)],
    )
}

#[cfg(test)]
mod tests;
