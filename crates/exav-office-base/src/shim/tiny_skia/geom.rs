// The transform and rectangle rules follow tiny-skia-path 0.12.0
// (src/transform.rs, src/rect.rs, src/size.rs).
// Copyright 2006 The Android Open Source Project
// Copyright 2020 Yevhenii Reizner
// Use of this source code is governed by a BSD-style license (BSD-3-Clause).

use kurbo::Affine;

#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct Point {
    pub x: f32,
    pub y: f32,
}

impl Point {
    pub fn from_xy(x: f32, y: f32) -> Self {
        Point { x, y }
    }

    pub fn zero() -> Self {
        Point::default()
    }
}

/// `x' = sx x + kx y + tx`, `y' = ky x + sy y + ty`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Transform {
    pub sx: f32,
    pub kx: f32,
    pub ky: f32,
    pub sy: f32,
    pub tx: f32,
    pub ty: f32,
}

impl Default for Transform {
    fn default() -> Self {
        Transform::identity()
    }
}

/// `a b + c d`, in `f64` so that large translations keep their digits.
fn mul_add_mul(a: f32, b: f32, c: f32, d: f32) -> f32 {
    (f64::from(a) * f64::from(b) + f64::from(c) * f64::from(d)) as f32
}

impl Transform {
    pub fn identity() -> Self {
        Transform::from_row(1.0, 0.0, 0.0, 1.0, 0.0, 0.0)
    }

    pub fn from_row(sx: f32, ky: f32, kx: f32, sy: f32, tx: f32, ty: f32) -> Self {
        Transform {
            sx,
            ky,
            kx,
            sy,
            tx,
            ty,
        }
    }

    pub fn from_translate(tx: f32, ty: f32) -> Self {
        Transform::from_row(1.0, 0.0, 0.0, 1.0, tx, ty)
    }

    pub fn from_scale(sx: f32, sy: f32) -> Self {
        Transform::from_row(sx, 0.0, 0.0, sy, 0.0, 0.0)
    }

    /// Degrees, clockwise on a y-down surface.
    pub fn from_rotate(angle: f32) -> Self {
        let v = angle.to_radians();
        let (a, b) = (v.cos(), v.sin());
        Transform::from_row(a, b, -b, a, 0.0, 0.0)
    }

    pub fn from_rotate_at(angle: f32, tx: f32, ty: f32) -> Self {
        Transform::from_translate(tx, ty)
            .pre_concat(Transform::from_rotate(angle))
            .pre_concat(Transform::from_translate(-tx, -ty))
    }

    pub fn is_finite(&self) -> bool {
        [self.sx, self.ky, self.kx, self.sy, self.tx, self.ty]
            .iter()
            .all(|v| v.is_finite())
    }

    pub fn is_identity(&self) -> bool {
        *self == Transform::identity()
    }

    fn has_skew(&self) -> bool {
        self.kx != 0.0 || self.ky != 0.0
    }

    /// `other` first, then `self`.
    #[must_use]
    pub fn pre_concat(&self, other: Self) -> Self {
        concat(*self, other)
    }

    /// `self` first, then `other`.
    #[must_use]
    pub fn post_concat(&self, other: Self) -> Self {
        concat(other, *self)
    }

    #[must_use]
    pub fn pre_translate(&self, tx: f32, ty: f32) -> Self {
        self.pre_concat(Transform::from_translate(tx, ty))
    }

    #[must_use]
    pub fn pre_scale(&self, sx: f32, sy: f32) -> Self {
        self.pre_concat(Transform::from_scale(sx, sy))
    }

    /// How long a unit step across and a unit step down become.
    pub fn get_scale(&self) -> (f32, f32) {
        (self.sx.hypot(self.kx), self.ky.hypot(self.sy))
    }

    #[must_use]
    pub fn post_translate(&self, tx: f32, ty: f32) -> Self {
        self.post_concat(Transform::from_translate(tx, ty))
    }

    pub fn map_points(&self, points: &mut [Point]) {
        if self.is_identity() {
            return;
        }
        for p in points {
            let (x, y) = (p.x, p.y);
            p.x = x * self.sx + y * self.kx + self.tx;
            p.y = x * self.ky + y * self.sy + self.ty;
        }
    }

    pub(super) fn affine(&self) -> Affine {
        Affine::new([self.sx, self.ky, self.kx, self.sy, self.tx, self.ty].map(f64::from))
    }
}

fn concat(a: Transform, b: Transform) -> Transform {
    if a.is_identity() {
        b
    } else if b.is_identity() {
        a
    } else if !a.has_skew() && !b.has_skew() {
        Transform::from_row(
            a.sx * b.sx,
            0.0,
            0.0,
            a.sy * b.sy,
            a.sx * b.tx + a.tx,
            a.sy * b.ty + a.ty,
        )
    } else {
        Transform::from_row(
            mul_add_mul(a.sx, b.sx, a.kx, b.ky),
            mul_add_mul(a.ky, b.sx, a.sy, b.ky),
            mul_add_mul(a.sx, b.kx, a.kx, b.sy),
            mul_add_mul(a.ky, b.kx, a.sy, b.sy),
            mul_add_mul(a.sx, b.tx, a.kx, b.ty) + a.tx,
            mul_add_mul(a.ky, b.tx, a.sy, b.ty) + a.ty,
        )
    }
}

/// A rectangle with finite sides, `left <= right` and `top <= bottom`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Rect {
    left: f32,
    top: f32,
    right: f32,
    bottom: f32,
}

impl Rect {
    pub fn from_ltrb(left: f32, top: f32, right: f32, bottom: f32) -> Option<Self> {
        let finite = [left, top, right, bottom].iter().all(|v| v.is_finite());
        (finite
            && left <= right
            && top <= bottom
            && (right - left).is_finite()
            && (bottom - top).is_finite())
        .then_some(Rect {
            left,
            top,
            right,
            bottom,
        })
    }

    pub fn from_xywh(x: f32, y: f32, w: f32, h: f32) -> Option<Self> {
        Rect::from_ltrb(x, y, w + x, h + y)
    }

    pub(super) fn from_points(points: &[Point]) -> Option<Self> {
        let first = points.first()?;
        let mut r = [first.x, first.y, first.x, first.y];
        for p in points {
            if !(p.x.is_finite() && p.y.is_finite()) {
                return None;
            }
            r = [r[0].min(p.x), r[1].min(p.y), r[2].max(p.x), r[3].max(p.y)];
        }
        Rect::from_ltrb(r[0], r[1], r[2], r[3])
    }

    pub fn x(&self) -> f32 {
        self.left
    }

    pub fn y(&self) -> f32 {
        self.top
    }

    pub fn left(&self) -> f32 {
        self.left
    }

    pub fn top(&self) -> f32 {
        self.top
    }

    pub fn right(&self) -> f32 {
        self.right
    }

    pub fn bottom(&self) -> f32 {
        self.bottom
    }

    pub fn width(&self) -> f32 {
        self.right - self.left
    }

    pub fn height(&self) -> f32 {
        self.bottom - self.top
    }

    /// The bounding box of the rectangle once transformed.
    pub fn transform(&self, ts: Transform) -> Option<Self> {
        let mut points = [
            Point::from_xy(self.left, self.top),
            Point::from_xy(self.right, self.top),
            Point::from_xy(self.left, self.bottom),
            Point::from_xy(self.right, self.bottom),
        ];
        ts.map_points(&mut points);
        Rect::from_points(&points)
    }
}

/// A size of at least one pixel each way.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IntSize {
    width: u32,
    height: u32,
}

impl IntSize {
    pub fn from_wh(width: u32, height: u32) -> Option<Self> {
        (width > 0 && height > 0).then_some(IntSize { width, height })
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }
}

/// A rectangle of whole pixels, not empty, whose right and bottom fit `i32`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct IntRect {
    x: i32,
    y: i32,
    width: u32,
    height: u32,
}

impl IntRect {
    pub fn from_xywh(x: i32, y: i32, width: u32, height: u32) -> Option<Self> {
        x.checked_add(i32::try_from(width).ok()?)?;
        y.checked_add(i32::try_from(height).ok()?)?;
        (width > 0 && height > 0).then_some(IntRect {
            x,
            y,
            width,
            height,
        })
    }

    pub fn from_ltrb(left: i32, top: i32, right: i32, bottom: i32) -> Option<Self> {
        let width = u32::try_from(right.checked_sub(left)?).ok()?;
        let height = u32::try_from(bottom.checked_sub(top)?).ok()?;
        IntRect::from_xywh(left, top, width, height)
    }

    pub fn x(&self) -> i32 {
        self.x
    }

    pub fn y(&self) -> i32 {
        self.y
    }

    pub fn left(&self) -> i32 {
        self.x
    }

    pub fn top(&self) -> i32 {
        self.y
    }

    pub fn right(&self) -> i32 {
        self.x + self.width as i32
    }

    pub fn bottom(&self) -> i32 {
        self.y + self.height as i32
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }
}
