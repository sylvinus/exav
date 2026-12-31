//! A font file made from pictures of glyphs, for the characters that no font
//! given has and that the viewer's device can draw.

use std::collections::{BTreeMap, BTreeSet};

use skrifa::raw::FontRef;
use skrifa::{MetadataProvider, Tag};

use crate::bold::{Contours, file};
use crate::shim::guard;
use crate::view::Needs;

/// Pixels an em the pictures are made at.
pub const EM: u16 = 96;
/// Font units a pixel: an outline goes between the pixels.
const UNITS: f32 = 16.0;
/// How far from a straight line, in pixels, the points on it may be.
const FLAT: f32 = 0.08;
/// The most characters asked for.
const MOST: usize = 8192;

/// The coverage of a glyph at [`EM`], a byte a pixel.
pub struct Picture {
    pub width: u32,
    pub height: u32,
    /// Of the left edge, right of the origin.
    pub left: i32,
    /// Of the top edge, above the baseline.
    pub top: i32,
    pub advance: f32,
    pub alpha: Vec<u8>,
}

impl Picture {
    fn is_sound(&self) -> bool {
        let most = 8 * u32::from(EM);
        let near = -(most as i32)..=most as i32;
        (1..=most).contains(&self.width)
            && (1..=most).contains(&self.height)
            && near.contains(&self.left)
            && near.contains(&self.top)
            && self.alpha.len() == (self.width * self.height) as usize
            && (0.0..=most as f32).contains(&self.advance)
    }

    /// The coverage of a pixel; the first of the picture is `(1, 1)`, and those
    /// around it have none.
    fn at(&self, x: u32, y: u32) -> u8 {
        let inside = |at: u32, side: u32| at.checked_sub(1).filter(|&at| at < side);
        match (inside(x, self.width), inside(y, self.height)) {
            (Some(x), Some(y)) => self.alpha[(y * self.width + x) as usize],
            _ => 0,
        }
    }

    /// The lines where the coverage passes a half, closed, in pixels from the
    /// top left corner of the picture.
    fn outline(&self) -> Vec<Vec<(f32, f32)>> {
        let wide = self.width + 2;
        // An edge joins the centres of two pixels: of `(x, y)` and of the one
        // to its right (even) or under it (odd).
        let edge = |x: u32, y: u32, down: bool| 2 * (y * wide + x) + u32::from(down);
        let mut next = BTreeMap::new();
        for y in 0..=self.height {
            for x in 0..=self.width {
                let corners = [(x, y), (x + 1, y), (x + 1, y + 1), (x, y + 1)]
                    .map(|(x, y)| self.at(x, y) >= 128);
                let sides = [
                    edge(x, y, false),
                    edge(x + 1, y, true),
                    edge(x, y + 1, false),
                    edge(x, y, true),
                ];
                for leaves in 0..4 {
                    if !corners[leaves] || corners[(leaves + 1) % 4] {
                        continue;
                    }
                    // The next side the way round where it is covered again.
                    let enters = (1..4)
                        .map(|step| (leaves + step) % 4)
                        .find(|&side| corners[(side + 1) % 4]);
                    if let Some(enters) = enters {
                        next.insert(sides[leaves], sides[enters]);
                    }
                }
            }
        }
        let mut lines = Vec::new();
        while let Some((first, mut at)) = next.pop_first() {
            let mut line = vec![self.crossing(first, wide)];
            while at != first {
                line.push(self.crossing(at, wide));
                let Some(following) = next.remove(&at) else {
                    break;
                };
                at = following;
            }
            lines.push(straightened(&line));
        }
        lines
    }

    /// Where on an edge the coverage is a half.
    fn crossing(&self, edge: u32, wide: u32) -> (f32, f32) {
        let (x, y) = (edge / 2 % wide, edge / 2 / wide);
        let down = edge % 2 == 1;
        let from = f32::from(self.at(x, y));
        let to = f32::from(self.at(x + u32::from(!down), y + u32::from(down)));
        let along = (127.5 - from) / (to - from);
        // The centre of the picture's first pixel is (1, 1) here.
        let (x, y) = (x as f32 - 0.5, y as f32 - 0.5);
        if down { (x, y + along) } else { (x + along, y) }
    }
}

/// `line` without the points that are on the way between two others.
fn straightened(line: &[(f32, f32)]) -> Vec<(f32, f32)> {
    let mut out: Vec<(f32, f32)> = Vec::new();
    let mut from = 0;
    for to in 1..=line.len() {
        let (a, b) = (line[from], line[to % line.len()]);
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let length = dx.hypot(dy).max(f32::EPSILON);
        let strays = |p: &(f32, f32)| ((p.0 - a.0) * dy - (p.1 - a.1) * dx).abs() > FLAT * length;
        if to - from > usize::from(EM) || line[from + 1..to].iter().any(strays) {
            out.push(a);
            from = to - 1;
        }
    }
    out.push(line[from]);
    out
}

/// A TrueType font with the glyphs of `pictures`; `None` when none is one.
pub fn font_of(pictures: &BTreeMap<char, Picture>) -> Option<Vec<u8>> {
    let units = |pixels: f32| (pixels * UNITS).round();
    let (mut glyf, mut loca, mut hmtx) = (Vec::new(), Vec::new(), Vec::new());
    // The first glyph is the one of no character.
    let mut cmap = Vec::new();
    loca.extend(0u32.to_be_bytes());
    hmtx.extend([u16::to_be_bytes(EM * UNITS as u16), [0, 0]].concat());
    let mut count = 1u16;
    let (mut most_points, mut most_contours, mut widest) = (0, 0, EM * UNITS as u16);
    for (&ch, picture) in pictures {
        if !picture.is_sound() || count == u16::MAX {
            continue;
        }
        let start = glyf.len();
        let mut pen = Contours::default();
        for line in picture.outline() {
            for (x, y) in line {
                pen.add(
                    units(picture.left as f32 + x),
                    units(picture.top as f32 - y),
                    true,
                );
            }
            pen.end();
        }
        let Some(left) = pen.write(&mut glyf) else {
            continue;
        };
        loca.extend(u32::try_from(start).ok()?.to_be_bytes());
        let advance = units(picture.advance) as u16;
        hmtx.extend([advance.to_be_bytes(), left.to_be_bytes()].concat());
        widest = widest.max(advance);
        most_points = most_points.max(pen.points.len() as u16);
        most_contours = most_contours.max(pen.ends.len() as u16);
        for field in [u32::from(ch), u32::from(ch), u32::from(count)] {
            cmap.extend(field.to_be_bytes());
        }
        count += 1;
    }
    if count == 1 {
        return None;
    }
    loca.extend(u32::try_from(glyf.len()).ok()?.to_be_bytes());

    let mut head = Fields::default();
    head.u32(0x0001_0000).u32(0).u32(0).u32(0x5f0f_3cf5);
    head.u16(0).u16(EM * UNITS as u16);
    // Dates, the box of all glyphs, the style, the smallest size, and the
    // direction; then `loca` in 32 bits.
    head.zeros(16 + 8 + 6).u16(1).u16(0);
    let (ascent, descent) = (units(0.9 * f32::from(EM)), units(0.25 * f32::from(EM)));
    let mut hhea = Fields::default();
    hhea.u32(0x0001_0000).u16(ascent as u16);
    hhea.u16((-descent as i16) as u16).u16(0).u16(widest);
    hhea.zeros(22).u16(count);
    let mut os2 = Fields::default();
    // Of a regular weight and width; then the line's height three times over.
    os2.u16(4).u16(EM * UNITS as u16).u16(400).u16(5);
    os2.zeros(54).u16(0x40).zeros(4);
    os2.u16(ascent as u16).u16((-descent as i16) as u16).u16(0);
    os2.u16(ascent as u16).u16(descent as u16).zeros(18);
    let mut maxp = Fields::default();
    maxp.u32(0x0001_0000).u16(count);
    maxp.u16(most_points).u16(most_contours).zeros(4).u16(2);
    maxp.zeros(16);
    let mut map = Fields::default();
    // One table, of format 12, for all of Unicode.
    map.u16(0).u16(1).u16(3).u16(10).u32(12);
    map.u16(12).u16(0).u32(16 + cmap.len() as u32).u32(0);
    map.u32(u32::from(count) - 1).0.extend(cmap);
    Some(file(&[
        (Tag::new(b"OS/2"), os2.0),
        (Tag::new(b"cmap"), map.0),
        (Tag::new(b"glyf"), glyf),
        (Tag::new(b"head"), head.0),
        (Tag::new(b"hhea"), hhea.0),
        (Tag::new(b"hmtx"), hmtx),
        (Tag::new(b"loca"), loca),
        (Tag::new(b"maxp"), maxp.0),
    ]))
}

#[derive(Default)]
struct Fields(Vec<u8>);

impl Fields {
    fn u16(&mut self, value: u16) -> &mut Self {
        self.0.extend(value.to_be_bytes());
        self
    }

    fn u32(&mut self, value: u32) -> &mut Self {
        self.0.extend(value.to_be_bytes());
        self
    }

    fn zeros(&mut self, count: usize) -> &mut Self {
        self.0.resize(self.0.len() + count, 0);
        self
    }
}

/// The characters of a file that no font given so far has.
#[derive(Default)]
pub struct Lacking(BTreeSet<char>);

impl Lacking {
    /// Those of `needs` the fallback faces have not.
    pub fn of(needs: &Needs) -> Self {
        let chars = needs.chars.iter().flat_map(|&(first, last)| first..=last);
        let mut lacking = Self(
            chars
                .filter_map(char::from_u32)
                .filter(|&ch| guard::has_a_glyph(ch))
                .collect(),
        );
        lacking.without(crate::fallback::text(false, false));
        lacking
    }

    /// Takes away those the font file `data` has, in any of its forms.
    pub fn without(&mut self, data: &[u8]) {
        if self.0.is_empty() {
            return;
        }
        let Ok(data) = crate::view::face(data, false) else {
            return;
        };
        if let Ok(font) = FontRef::new(&data) {
            let map = font.charmap();
            self.0.retain(|&ch| map.map(ch).is_none());
        }
    }

    pub fn chars(&self) -> impl Iterator<Item = char> + '_ {
        self.0.iter().copied().take(MOST)
    }

    /// The language the ideographs are in: 1 for Japanese, 4 for Korean, 0
    /// when nothing says.
    pub fn language(&self) -> u32 {
        let has = |range: std::ops::RangeInclusive<char>| self.0.range(range).next().is_some();
        if has('\u{3041}'..='\u{30ff}') {
            1
        } else if has('\u{ac00}'..='\u{d7a3}') {
            4
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use skrifa::instance::{LocationRef, Size};
    use skrifa::raw::TableProvider;

    /// A ring: a square of `side` pixels with a hole in the middle third.
    fn ring(side: u32) -> Picture {
        let third = side / 3;
        let hole = |at: u32| (third..2 * third).contains(&at);
        let alpha = (0..side * side)
            .map(|i| {
                if hole(i % side) && hole(i / side) {
                    0
                } else {
                    255
                }
            })
            .collect();
        Picture {
            width: side,
            height: side,
            left: 6,
            top: 70,
            advance: 90.5,
            alpha,
        }
    }

    #[test]
    fn a_picture_becomes_an_outline_with_its_hole() {
        let lines = ring(60).outline();
        assert_eq!(lines.len(), 2);
        let area = |line: &[(f32, f32)]| {
            let turned = line.iter().cycle().skip(1);
            line.iter()
                .zip(turned)
                .map(|(a, b)| a.0 * b.1 - b.0 * a.1)
                .sum::<f32>()
                / 2.0
        };
        let areas = [area(&lines[0]), area(&lines[1])];
        // Around the hole the other way.
        assert!(areas[0] * areas[1] < 0.0, "{areas:?}");
        assert!((areas[0].abs() - 3600.0).abs() < 2.0, "{areas:?}");
        assert!((areas[1].abs() - 400.0).abs() < 2.0, "{areas:?}");
        // The corners, cut by half a pixel, and nothing between them.
        assert_eq!(lines[0].len(), 8);
    }

    #[test]
    fn pixels_that_touch_at_a_corner_give_closed_lines() {
        let alpha = (0..64).map(|i| if (i / 8 + i) % 2 == 0 { 255 } else { 0 });
        let board = Picture {
            width: 8,
            height: 8,
            alpha: alpha.collect(),
            ..ring(3)
        };
        for line in board.outline() {
            assert!(line.len() >= 3);
            let (a, b) = (line[0], line[line.len() - 1]);
            assert!((a.0 - b.0).hypot(a.1 - b.1) < 13.0);
        }
    }

    #[test]
    fn the_font_draws_the_characters_it_was_given() {
        let mut pictures = BTreeMap::from([('漢', ring(60)), ('字', ring(30))]);
        pictures.insert('\u{20000}', ring(60));
        pictures.insert(
            'x',
            Picture {
                width: 7,
                ..ring(60)
            },
        );
        let made = font_of(&pictures).unwrap();
        let font = FontRef::new(&made).unwrap();
        assert_eq!(font.maxp().unwrap().num_glyphs(), 4);
        let line = font.os2().unwrap();
        assert_eq!(font.table_data(Tag::new(b"OS/2")).unwrap().len(), 96);
        let head = (line.us_weight_class(), line.fs_selection().bits());
        assert_eq!(head, (400, 0x40));
        assert_eq!(
            line.s_typo_ascender(),
            font.hhea().unwrap().ascender().to_i16()
        );
        assert_eq!(line.us_win_descent(), 384);
        assert_eq!(font.charmap().map('x'), None);
        assert!(font.charmap().map('\u{20000}').is_some());
        let id = font.charmap().map('漢').unwrap();
        let metrics = font.glyph_metrics(Size::new(96.0), LocationRef::default());
        assert_eq!(metrics.advance_width(id), Some(90.5));
        let bounds = metrics.bounds(id).unwrap();
        assert_eq!(
            [bounds.x_min, bounds.y_min, bounds.x_max, bounds.y_max],
            [6.0, 10.0, 66.0, 70.0]
        );
        assert!(font_of(&BTreeMap::new()).is_none());
    }

    #[test]
    fn what_a_font_has_is_no_longer_lacking() {
        let needs = Needs {
            chars: vec![
                (0x300, 0x300),
                (0x3042, 0x3043),
                (0xfe0f, 0xfe0f),
                (0xd800, 0xd801),
            ],
            ..Needs::default()
        };
        let mut lacking = Lacking::of(&needs);
        assert_eq!(lacking.language(), 1);
        assert!(lacking.chars().any(|ch| ch == 'あ'));
        assert!(!lacking.chars().any(|ch| ch == '\u{fe0f}'));
        lacking.without(b"no font");
        lacking.without(&font_of(&BTreeMap::from([('あ', ring(60))])).unwrap());
        assert!(!lacking.chars().any(|ch| ch == 'あ'));
        assert!(lacking.chars().any(|ch| ch == 'ぃ'));
    }
}
