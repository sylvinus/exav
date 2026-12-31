//! A bold font file made from a variable one. The copied code draws a font file
//! at its default weight only.

use skrifa::instance::Size;
use skrifa::outline::{DrawSettings, OutlinePen};
use skrifa::raw::{FontRef, TableProvider};
use skrifa::{GlyphId, MetadataProvider, Tag};

const BOLD: f32 = 700.0;

/// The TrueType font `data` holds at weight 700, as a font file with no axis.
/// `None` when it has no weight axis that goes from under 600 to 700, or no
/// `glyf` outlines. Kerning stays that of the default weight.
pub fn bold(data: &[u8]) -> Option<Vec<u8>> {
    let font = FontRef::new(data).ok()?;
    let weight = Tag::new(b"wght");
    let axis = font.axes().iter().find(|axis| axis.tag() == weight)?;
    if axis.default_value() >= 600.0 || axis.max_value() < BOLD {
        return None;
    }
    font.glyf().ok()?;
    let place = font.axes().location([(weight, BOLD)]);
    let widths = font.glyph_metrics(Size::unscaled(), &place);
    let outlines = font.outline_glyphs();
    let count = font.maxp().ok()?.num_glyphs();

    let (mut glyf, mut loca, mut hmtx) = (Vec::new(), Vec::new(), Vec::new());
    let (mut most_points, mut most_contours) = (0, 0);
    for id in 0..count {
        let id = GlyphId::from(id);
        loca.extend(u32::try_from(glyf.len()).ok()?.to_be_bytes());
        let mut pen = Contours::default();
        if let Some(glyph) = outlines.get(id) {
            glyph
                .draw(DrawSettings::unhinted(Size::unscaled(), &place), &mut pen)
                .ok()?;
        }
        let left = pen.write(&mut glyf)?;
        most_points = most_points.max(pen.points.len() as u16);
        most_contours = most_contours.max(pen.ends.len() as u16);
        let advance = widths.advance_width(id).unwrap_or(0.0).round() as u16;
        hmtx.extend(advance.to_be_bytes());
        hmtx.extend(left.to_be_bytes());
    }
    loca.extend(u32::try_from(glyf.len()).ok()?.to_be_bytes());

    let mut tables = Vec::new();
    for record in font.table_directory().table_records() {
        let tag = record.tag();
        let mut table = match &tag.to_be_bytes() {
            // What depends on the axes, and hints for the old outlines.
            b"fvar" | b"gvar" | b"avar" | b"cvar" | b"HVAR" | b"MVAR" | b"VVAR" | b"STAT"
            | b"fpgm" | b"prep" | b"cvt " | b"hdmx" | b"LTSH" | b"VDMX" | b"DSIG" => continue,
            b"glyf" => std::mem::take(&mut glyf),
            b"loca" => std::mem::take(&mut loca),
            b"hmtx" => std::mem::take(&mut hmtx),
            _ => font.table_data(tag)?.as_bytes().to_vec(),
        };
        match &tag.to_be_bytes() {
            b"head" => {
                let style = u16::from_be_bytes([*table.get(44)?, *table.get(45)?]);
                put(&mut table, 44, style | 1)?;
                put(&mut table, 50, 1)?;
            }
            b"hhea" => put(&mut table, 34, count)?,
            b"maxp" => {
                put(&mut table, 6, most_points)?;
                put(&mut table, 8, most_contours)?;
            }
            b"OS/2" => {
                let look = u16::from_be_bytes([*table.get(62)?, *table.get(63)?]);
                put(&mut table, 4, BOLD as u16)?;
                // Bold, and no longer regular.
                put(&mut table, 62, (look | 1 << 5) & !(1 << 6))?;
            }
            _ => {}
        }
        tables.push((tag, table));
    }
    Some(file(&tables))
}

fn put(table: &mut [u8], at: usize, value: u16) -> Option<()> {
    table
        .get_mut(at..at + 2)?
        .copy_from_slice(&value.to_be_bytes());
    Some(())
}

/// The checksums are left at zero: no reader here looks at them.
pub(crate) fn file(tables: &[(Tag, Vec<u8>)]) -> Vec<u8> {
    let count = tables.len() as u16;
    let log = count.max(1).ilog2() as u16;
    let mut out = vec![0, 1, 0, 0];
    for field in [count, 16 << log, log, (count - (1 << log)) * 16] {
        out.extend(field.to_be_bytes());
    }
    let mut at = 12 + 16 * tables.len();
    for (tag, table) in tables {
        out.extend(tag.to_be_bytes());
        for field in [0, at as u32, table.len() as u32] {
            out.extend(field.to_be_bytes());
        }
        at += table.len().next_multiple_of(4);
    }
    for (_, table) in tables {
        out.extend(table);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

/// The points of a glyph, on the curve or not, and the last one of each contour.
#[derive(Default)]
pub(crate) struct Contours {
    pub(crate) points: Vec<(i16, i16, bool)>,
    pub(crate) ends: Vec<u16>,
    start: usize,
    /// It holds a cubic curve, which `glyf` cannot.
    cubic: bool,
}

impl Contours {
    pub(crate) fn add(&mut self, x: f32, y: f32, on: bool) {
        self.points.push((x.round() as i16, y.round() as i16, on));
    }

    pub(crate) fn end(&mut self) {
        // The point a contour comes back to is its first one.
        if self.points.len() > self.start + 1 && self.points.last() == self.points.get(self.start) {
            self.points.pop();
        }
        if self.points.len() > self.start {
            self.ends.push((self.points.len() - 1) as u16);
        }
        self.start = self.points.len();
    }

    /// Adds the glyph to `glyf`, nothing for a blank one, and gives its left
    /// edge.
    pub(crate) fn write(&mut self, glyf: &mut Vec<u8>) -> Option<i16> {
        self.end();
        if self.cubic || self.points.len() > usize::from(u16::MAX) {
            return None;
        }
        if self.points.is_empty() {
            return Some(0);
        }
        let edge = |pick: fn(&(i16, i16, bool)) -> i16| {
            let all = || self.points.iter().map(pick);
            (all().min().unwrap_or(0), all().max().unwrap_or(0))
        };
        let ((left, right), (bottom, top)) = (edge(|p| p.0), edge(|p| p.1));
        for field in [self.ends.len() as i16, left, bottom, right, top] {
            glyf.extend(field.to_be_bytes());
        }
        for end in &self.ends {
            glyf.extend(end.to_be_bytes());
        }
        glyf.extend([0, 0]);
        glyf.extend(self.points.iter().map(|p| u8::from(p.2)));
        for pick in [|p: &(i16, i16, bool)| p.0, |p: &(i16, i16, bool)| p.1] {
            let mut last = 0i16;
            for point in &self.points {
                glyf.extend(pick(point).wrapping_sub(last).to_be_bytes());
                last = pick(point);
            }
        }
        glyf.resize(glyf.len().next_multiple_of(4), 0);
        Some(left)
    }
}

impl OutlinePen for Contours {
    fn move_to(&mut self, x: f32, y: f32) {
        self.end();
        self.add(x, y, true);
    }

    fn line_to(&mut self, x: f32, y: f32) {
        self.add(x, y, true);
    }

    fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        self.add(cx, cy, false);
        self.add(x, y, true);
    }

    fn curve_to(&mut self, _: f32, _: f32, _: f32, _: f32, _: f32, _: f32) {
        self.cubic = true;
    }

    fn close(&mut self) {
        self.end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sfnt(woff2: &[u8]) -> Vec<u8> {
        exav_unpack::woff2::decode(woff2, 1 << 24).unwrap()
    }

    /// Keeps the points of an outline, rounded.
    #[derive(Default)]
    struct Ends(Vec<(i32, i32)>);

    impl OutlinePen for Ends {
        fn move_to(&mut self, x: f32, y: f32) {
            self.0.push((x.round() as i32, y.round() as i32));
        }
        fn line_to(&mut self, x: f32, y: f32) {
            self.move_to(x, y);
        }
        fn quad_to(&mut self, _: f32, _: f32, x: f32, y: f32) {
            self.move_to(x, y);
        }
        fn curve_to(&mut self, _: f32, _: f32, _: f32, _: f32, x: f32, y: f32) {
            self.move_to(x, y);
        }
        fn close(&mut self) {}
    }

    #[test]
    fn a_variable_font_gives_a_bold_file() {
        let data = sfnt(include_bytes!(
            "../../exav-render/fonts/pdf/Arimo-wght.woff2"
        ));
        let made = bold(&data).unwrap();
        let (from, to) = (FontRef::new(&data).unwrap(), FontRef::new(&made).unwrap());
        assert!(to.axes().is_empty());
        assert_eq!(to.attributes().weight.value(), BOLD);
        let place = from.axes().location([("wght", BOLD)]);
        let widths = from.glyph_metrics(Size::unscaled(), &place);
        let plain = from.glyph_metrics(Size::unscaled(), skrifa::instance::LocationRef::default());
        let own = to.glyph_metrics(Size::unscaled(), skrifa::instance::LocationRef::default());
        for text in ['a', 'B', '%', 'é', 'Ж'] {
            let id = to.charmap().map(text).unwrap();
            assert_eq!(
                own.advance_width(id),
                widths.advance_width(id).map(f32::round)
            );
            let (mut want, mut got) = (Ends::default(), Ends::default());
            let draw = |font: &FontRef<'_>, settings: DrawSettings<'_>, pen: &mut Ends| {
                font.outline_glyphs()
                    .get(id)
                    .unwrap()
                    .draw(settings, pen)
                    .unwrap();
            };
            draw(
                &from,
                DrawSettings::unhinted(Size::unscaled(), &place),
                &mut want,
            );
            draw(
                &to,
                DrawSettings::unhinted(Size::unscaled(), skrifa::instance::LocationRef::default()),
                &mut got,
            );
            want.0.sort_unstable();
            want.0.dedup();
            got.0.sort_unstable();
            got.0.dedup();
            assert_eq!(got.0, want.0, "{text}");
        }
        let b = to.charmap().map('b').unwrap();
        assert!(own.advance_width(b) > plain.advance_width(b));
    }

    #[test]
    fn a_font_with_no_weight_axis_gives_none() {
        let data = sfnt(include_bytes!(
            "../../exav-render/fonts/pdf/Tinos-Regular.woff2"
        ));
        assert!(bold(&data).is_none());
        assert!(bold(&data[..100]).is_none());
        assert!(bold(b"").is_none());
    }
}
