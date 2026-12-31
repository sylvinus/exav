// Parts of the colour arithmetic follow tiny-skia 0.12.0 (src/color.rs).
// Copyright 2006 The Android Open Source Project
// Copyright 2020 Yevhenii Reizner
// Use of this source code is governed by a BSD-style license (BSD-3-Clause).

/// A colour with straight (not premultiplied) alpha, each channel in `0..=1`.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Color {
    r: f32,
    g: f32,
    b: f32,
    a: f32,
}

fn unit(v: f32) -> Option<f32> {
    (0.0..=1.0).contains(&v).then_some(v)
}

/// `v` brought into `0..=1`, NaN to 0.
pub(super) fn bound(v: f32) -> f32 {
    if v > 0.0 { v.min(1.0) } else { 0.0 }
}

pub(super) fn to_u8(v: f32) -> u8 {
    (v * 255.0 + 0.5) as u8
}

impl Color {
    pub const TRANSPARENT: Color = Color {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 0.0,
    };
    pub const BLACK: Color = Color {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 1.0,
    };
    pub const WHITE: Color = Color {
        r: 1.0,
        g: 1.0,
        b: 1.0,
        a: 1.0,
    };

    pub fn from_rgba(r: f32, g: f32, b: f32, a: f32) -> Option<Self> {
        Some(Color {
            r: unit(r)?,
            g: unit(g)?,
            b: unit(b)?,
            a: unit(a)?,
        })
    }

    pub fn from_rgba8(r: u8, g: u8, b: u8, a: u8) -> Self {
        let f = |v: u8| f32::from(v) / 255.0;
        Color {
            r: f(r),
            g: f(g),
            b: f(b),
            a: f(a),
        }
    }

    pub fn red(&self) -> f32 {
        self.r
    }

    pub fn green(&self) -> f32 {
        self.g
    }

    pub fn blue(&self) -> f32 {
        self.b
    }

    pub fn alpha(&self) -> f32 {
        self.a
    }

    pub fn is_opaque(&self) -> bool {
        self.a == 1.0
    }

    pub fn apply_opacity(&mut self, opacity: f32) {
        self.a = bound(self.a * bound(opacity));
    }

    pub fn to_color_u8(&self) -> ColorU8 {
        ColorU8::from_rgba(to_u8(self.r), to_u8(self.g), to_u8(self.b), to_u8(self.a))
    }

    pub(super) fn premultiplied_u8(&self) -> [u8; 4] {
        let a = self.a;
        [
            to_u8(self.r * a),
            to_u8(self.g * a),
            to_u8(self.b * a),
            to_u8(a),
        ]
    }
}

/// A straight-alpha colour of 8 bits a channel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ColorU8([u8; 4]);

/// `round(c * a / 255)`.
pub(super) fn mul_u8(c: u8, a: u8) -> u8 {
    let prod = u32::from(c) * u32::from(a) + 128;
    ((prod + (prod >> 8)) >> 8) as u8
}

impl ColorU8 {
    pub fn from_rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        ColorU8([r, g, b, a])
    }

    pub fn red(self) -> u8 {
        self.0[0]
    }

    pub fn green(self) -> u8 {
        self.0[1]
    }

    pub fn blue(self) -> u8 {
        self.0[2]
    }

    pub fn alpha(self) -> u8 {
        self.0[3]
    }

    pub fn premultiply(&self) -> PremultipliedColorU8 {
        let [r, g, b, a] = self.0;
        if a == 255 {
            PremultipliedColorU8 { r, g, b, a }
        } else {
            PremultipliedColorU8 {
                r: mul_u8(r, a),
                g: mul_u8(g, a),
                b: mul_u8(b, a),
                a,
            }
        }
    }
}

/// A premultiplied pixel, stored as the bytes `r, g, b, a`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, bytemuck::Zeroable, bytemuck::Pod)]
pub struct PremultipliedColorU8 {
    r: u8,
    g: u8,
    b: u8,
    a: u8,
}

impl PremultipliedColorU8 {
    pub const TRANSPARENT: Self = PremultipliedColorU8 {
        r: 0,
        g: 0,
        b: 0,
        a: 0,
    };

    /// `None` when a channel is above the alpha.
    pub fn from_rgba(r: u8, g: u8, b: u8, a: u8) -> Option<Self> {
        (r <= a && g <= a && b <= a).then_some(PremultipliedColorU8 { r, g, b, a })
    }

    pub(super) fn from_bytes([r, g, b, a]: [u8; 4]) -> Self {
        PremultipliedColorU8 { r, g, b, a }
    }

    pub(super) fn bytes(self) -> [u8; 4] {
        [self.r, self.g, self.b, self.a]
    }

    pub fn red(self) -> u8 {
        self.r
    }

    pub fn green(self) -> u8 {
        self.g
    }

    pub fn blue(self) -> u8 {
        self.b
    }

    pub fn alpha(self) -> u8 {
        self.a
    }

    pub fn demultiply(&self) -> ColorU8 {
        if self.a == 255 {
            return ColorU8(self.bytes());
        }
        let a = f64::from(self.a) / 255.0;
        let straight = |v: u8| (f64::from(v) / a + 0.5) as u8;
        ColorU8([straight(self.r), straight(self.g), straight(self.b), self.a])
    }
}
