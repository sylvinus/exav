// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Display-list hit testing and selection geometry.
//!
//! Two directions, both reading the display list alone and both working in
//! page-local coordinates: a point resolves to a document position, and a
//! document range resolves to highlight rectangles.
//!
//! A point is resolved in a fixed order. A direct hit inside a text or glyph
//! primitive's box wins first (its vertical band is padded by
//! `BAND_SLACK` so a click just above or below the glyphs still lands). Next
//! comes a direct hit on an image that carries a document position, where the
//! caret parks at its start. Failing both, the nearest line by vertical-centre
//! distance is chosen, then the nearest primitive on that line — inside a run
//! the position interpolates between caret stops, outside it snaps to the
//! closer edge.
//!
//! A run's vertical band is derived from its font size: the top sits one font
//! size above the baseline and the bottom a quarter of one below. A glyph run
//! additionally takes its horizontal extent from the real glyph geometry —
//! leftmost `x` to the trailing glyph's `x + advance` — so mixed-font lines do
//! not drift. Combining marks sit above the baseline, so the largest glyph `y`
//! is the base baseline.
//!
//! Caret stops are grapheme boundaries spread across the run's width for text
//! primitives and shaped cluster bounds for glyph runs. In an RTL run visual
//! order is inverted against logical order, so the physical left and right
//! edges map to the logical end and start respectively.
//!
//! Two primitives share a visual line when they agree on the enclosing table
//! and cell, on the paragraph's line index, and then on paragraph id, block key
//! or block id — whichever identity is present. With no identity at all,
//! adjacency of document positions decides.
//!
//! Region scoping matters because a page carries several independent
//! documents. [`hit_test_regions`] lets direct body hits override header and
//! footer bands, then tests their vertical bounds and the page's note
//! areas, resolving inside the winning one and returning the region kind with
//! the part that owns it — an `rId` for a band, a note id for a note, whose
//! story is `fn:{id}` / `en:{id}`. The position then addresses THAT document,
//! never the body. [`range_rects_in_region`] is the selection-geometry twin,
//! scoped by [`RegionScope`], and [`range_rects`] the body-only wrapper. The
//! same header/footer part paints on every page that uses it, so a scoped range
//! query emits one rect set per such page, each stamped with its own page index.
//!
//! Resolving a point also reports what it landed on ([`HoverTarget`]), which a
//! pointer cursor needs and a position cannot give: the nearest-line fallback
//! answers everywhere on a page carrying any text. The target instead names
//! what a click would act on, in the pointer path's own order — a selectable
//! image, then a run's own box, then `in_typeable_area`.

use crate::docx_layout::display_list::{
    DisplayBounds, DisplayList, DisplayPage, DocAttrs, HfRegion, ImagePrimitive, NoteRegion,
    Primitive, ShapePathCommand, ShapePrimitive, TableCellRef, doc_attrs, note_group_id,
};
use serde::Serialize;
use serde_json::{Number, Value};
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;
use unicode_segmentation::UnicodeSegmentation;

#[path = "hit_connector.rs"]
mod connector;

#[cfg(any())]
thread_local! {
    static TEXT_HIT_BUILD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LINE_OWNER_COMPARE_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static CARET_STOPS_BUILD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static KEPT_RANGE_PAGE_BUILD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static RANGE_RECT_PAGE_VISITS: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Vertical slack (px) added on each side of a run's band when testing a
/// pointer, so a click in the leading still hits the line.
const BAND_SLACK: f64 = 4.0;

/// Share of a run's font size its glyphs paint above and below the baseline, about the cap
/// height and the descender depth: only there does body text take a header or footer click.
const INK_ASCENT_EM: f64 = 0.7;
const INK_DESCENT_EM: f64 = 0.2;

/// Width (px) of the selection sliver drawn for a blank line, which has no
/// glyphs of its own to highlight.
const BLANK_LINE_SELECTION_WIDTH: f64 = 4.0;

/// Tolerance (px) within which two band centres count as the same line.
const LINE_CENTER_EPSILON: f64 = 0.5;

const CARET_MIDPOINT_EPSILON: f64 = 0.001;

/// parse the px size out of a CSS font shorthand ("700 16px Calibri, ...")
fn font_px(font: &str) -> f64 {
    for token in font.split_whitespace() {
        if let Some(num) = token.strip_suffix("px")
            && let Ok(v) = num.parse::<f64>()
        {
            return v;
        }
    }
    14.666667 // 11pt default
}

/// a positioned text-bearing primitive flattened to shared hit geometry.
/// Caret stops are built lazily: most queries walk every text primitive of a
/// region for range overlap but resolve caret x for only the few that
/// intersect, and stop construction is the expensive part.
struct TextHit<'a> {
    attrs: &'a DocAttrs,
    x: f64,
    width: f64,
    baseline: f64,
    top: f64,
    bottom: f64,
    doc_start: i64,
    doc_end: i64,
    stops_source: StopsSource<'a>,
    caret_stops: StopsCell<'a>,
}

/// Where a text hit keeps its lazily built caret stops: in the hit, or in a
/// [`RangeRectPages`] page that outlives the query.
enum StopsCell<'a> {
    Own(std::cell::OnceCell<RunCaretStops>),
    Kept(&'a std::cell::OnceCell<RunCaretStops>),
}

enum StopsSource<'a> {
    Text(&'a crate::docx_layout::display_list::TextRunPrimitive),
    Glyphs {
        text: &'a str,
        glyphs: &'a [crate::docx_layout::display_list::PlacedGlyph],
        rtl: bool,
    },
}

impl TextHit<'_> {
    fn stops(&self) -> &RunCaretStops {
        let cell = match &self.caret_stops {
            StopsCell::Own(cell) => cell,
            StopsCell::Kept(cell) => *cell,
        };
        cell.get_or_init(|| {
            #[cfg(any())]
            CARET_STOPS_BUILD_COUNT.with(|count| count.set(count.get() + 1));
            let stops = match self.stops_source {
                StopsSource::Text(run) => canvas_caret_stops(run, self.doc_start, self.doc_end)
                    .unwrap_or_else(|| {
                        text_caret_stops(
                            &run.text,
                            self.x,
                            self.width,
                            is_rtl(&run.attrs, run.rtl),
                            self.doc_start,
                            self.doc_end,
                        )
                    }),
                StopsSource::Glyphs { text, glyphs, rtl } => {
                    let stops = glyph_caret_stops(text, glyphs, rtl, self.doc_start, self.doc_end);
                    if stops.is_empty() {
                        text_caret_stops(
                            text,
                            self.x,
                            self.width,
                            rtl,
                            self.doc_start,
                            self.doc_end,
                        )
                    } else {
                        stops
                    }
                }
            };
            RunCaretStops {
                doc_start: self.doc_start,
                stops,
            }
        })
    }
}

#[derive(Debug)]
struct RunCaretStops {
    doc_start: i64,
    stops: Vec<CaretStop>,
}

#[derive(Clone, Copy, Debug)]
struct CaretStop {
    x: f64,
    position: i64,
}

fn is_rtl(attrs: &DocAttrs, rtl: Option<bool>) -> bool {
    rtl == Some(true) || attrs.bidi_level.is_some_and(|level| level % 2 == 1)
}

fn doc_position_at_utf16(doc_start: i64, doc_end: i64, utf16_offset: i64, utf16_len: i64) -> i64 {
    if utf16_offset <= 0 {
        doc_start
    } else if utf16_offset >= utf16_len {
        doc_end
    } else {
        (doc_start + utf16_offset).min(doc_end)
    }
}

/// Caret stops spread evenly across a run's width, one per grapheme boundary.
/// In an RTL run the visual index counts down the logical boundaries.
fn text_caret_stops(
    text: &str,
    x: f64,
    width: f64,
    rtl: bool,
    doc_start: i64,
    doc_end: i64,
) -> Vec<CaretStop> {
    let mut utf16_boundaries = Vec::with_capacity(text.graphemes(true).count() + 1);
    let mut utf16_len = 0_i64;
    utf16_boundaries.push(utf16_len);
    for cluster in text.graphemes(true) {
        utf16_len += cluster.encode_utf16().count() as i64;
        utf16_boundaries.push(utf16_len);
    }
    let cluster_count = utf16_boundaries.len().saturating_sub(1);
    if cluster_count == 0 || width <= 0.0 {
        return vec![CaretStop {
            x,
            position: if rtl { doc_end } else { doc_start },
        }];
    }
    (0..=cluster_count)
        .map(|visual_index| {
            let logical_index = if rtl {
                cluster_count - visual_index
            } else {
                visual_index
            };
            CaretStop {
                x: x + width * visual_index as f64 / cluster_count as f64,
                position: doc_position_at_utf16(
                    doc_start,
                    doc_end,
                    utf16_boundaries[logical_index],
                    utf16_len,
                ),
            }
        })
        .collect()
}

fn canvas_caret_stops(
    run: &crate::docx_layout::display_list::TextRunPrimitive,
    doc_start: i64,
    doc_end: i64,
) -> Option<Vec<CaretStop>> {
    if is_rtl(&run.attrs, run.rtl) {
        return None;
    }
    let clusters = run.attrs.canvas_clusters.as_ref()?;
    let x = run.x.as_f64()?;
    let scale = run
        .horizontal_scale
        .as_ref()
        .and_then(Number::as_f64)
        .unwrap_or(100.0)
        / 100.0
        * run
            .substitute_scale
            .as_ref()
            .and_then(Number::as_f64)
            .unwrap_or(1.0);
    let utf16_len = run.text.encode_utf16().count() as i64;
    let mut byte = 0;
    let mut utf16 = 0;
    let mut stops = Vec::with_capacity(clusters.len() + 1);
    for cluster in clusters.iter() {
        let range = if let Some(range) = &cluster.source_range {
            range.clone()
        } else {
            if cluster.text.is_empty() || !run.text.get(byte..)?.starts_with(&cluster.text) {
                return None;
            }
            byte..byte + cluster.text.len()
        };
        if range.start > byte || range.end < byte || run.text.get(range.clone())?.is_empty() {
            return None;
        }
        if range.start == byte {
            stops.push(CaretStop {
                x: x + cluster.offset.as_f64()? * scale,
                position: doc_position_at_utf16(doc_start, doc_end, utf16, utf16_len),
            });
        }
        utf16 += run.text.get(byte..range.end)?.encode_utf16().count() as i64;
        byte = range.end;
    }
    if byte != run.text.len() || stops.is_empty() {
        return None;
    }
    stops.push(CaretStop {
        x: x + run.width.as_f64()?,
        position: doc_end,
    });
    stops.sort_by(|left, right| {
        left.x
            .total_cmp(&right.x)
            .then(left.position.cmp(&right.position))
    });
    Some(stops)
}

/// Caret stops taken from shaped cluster bounds, so reordered clusters land on
/// real boundaries rather than an even split across the run. Inside one Latin,
/// Greek or Cyrillic cluster of several graphemes, such as an "ffi" ligature,
/// Word splits the cluster's advance evenly between them; a base letter with
/// its combining marks stays one grapheme and gains no stop. A run with fewer
/// document positions than text units, such as a field result, has only its
/// two outer edges, so its start and end never collapse onto an inner cluster.
fn glyph_caret_stops(
    text: &str,
    glyphs: &[crate::docx_layout::display_list::PlacedGlyph],
    rtl: bool,
    doc_start: i64,
    doc_end: i64,
) -> Vec<CaretStop> {
    let mut bounds: BTreeMap<usize, (f64, f64)> = BTreeMap::new();
    for glyph in glyphs {
        let start = glyph.x.min(glyph.x + glyph.advance);
        let end = glyph.x.max(glyph.x + glyph.advance);
        let entry = bounds
            .entry(glyph.cluster as usize)
            .or_insert((f64::INFINITY, f64::NEG_INFINITY));
        entry.0 = entry.0.min(start);
        entry.1 = entry.1.max(end);
    }
    let clusters: Vec<(usize, f64, f64)> = bounds
        .into_iter()
        .filter_map(|(byte, (left, right))| {
            text.is_char_boundary(byte).then_some((byte, left, right))
        })
        .collect();
    let utf16_len = text.encode_utf16().count() as i64;
    if doc_end - doc_start < utf16_len && !clusters.is_empty() {
        let left = clusters
            .iter()
            .map(|(_, left, _)| *left)
            .fold(f64::INFINITY, f64::min);
        let right = clusters
            .iter()
            .map(|(_, _, right)| *right)
            .fold(f64::NEG_INFINITY, f64::max);
        let (left_position, right_position) = if rtl {
            (doc_end, doc_start)
        } else {
            (doc_start, doc_end)
        };
        return vec![
            CaretStop {
                x: left,
                position: left_position,
            },
            CaretStop {
                x: right,
                position: right_position,
            },
        ];
    }
    let one_position_per_unit = doc_end - doc_start == utf16_len;
    let mut stops = Vec::with_capacity(clusters.len() * 2);
    // clusters are byte-ordered and contiguous (each ends where the next
    // starts), so UTF-16 offsets accumulate in one linear pass — a per-cluster
    // prefix rescan would be quadratic in the run length
    let mut logical_cursor = clusters.first().map_or(0, |(byte, _, _)| {
        text.get(..*byte)
            .map_or(0, |prefix| prefix.encode_utf16().count() as i64)
    });
    for (index, (byte_start, left, right)) in clusters.iter().copied().enumerate() {
        let byte_end = clusters
            .get(index + 1)
            .map_or(text.len(), |(byte, _, _)| *byte);
        let Some(cluster_text) = text.get(byte_start..byte_end) else {
            continue;
        };
        let logical_start = logical_cursor;
        let logical_end = logical_start + cluster_text.encode_utf16().count() as i64;
        logical_cursor = logical_end;
        let start_position = doc_position_at_utf16(doc_start, doc_end, logical_start, utf16_len);
        let end_position = doc_position_at_utf16(doc_start, doc_end, logical_end, utf16_len);
        stops.push(CaretStop {
            x: left,
            position: if rtl { end_position } else { start_position },
        });
        stops.push(CaretStop {
            x: right,
            position: if rtl { start_position } else { end_position },
        });
        if !one_position_per_unit || exav_render_ooxml::ooxml_text::word_typography_mask(cluster_text).contains(&false)
        {
            continue;
        }
        let graphemes: Vec<&str> = cluster_text.graphemes(true).collect();
        let count = graphemes.len();
        let mut inner = logical_start;
        for (index, grapheme) in graphemes.iter().enumerate().take(count.saturating_sub(1)) {
            inner += grapheme.encode_utf16().count() as i64;
            let share = (right - left) * (index + 1) as f64 / count as f64;
            stops.push(CaretStop {
                x: if rtl { right - share } else { left + share },
                position: doc_position_at_utf16(doc_start, doc_end, inner, utf16_len),
            });
        }
    }
    stops.sort_by(|left, right| {
        left.x
            .total_cmp(&right.x)
            .then(left.position.cmp(&right.position))
    });
    stops.dedup_by(|left, right| left.x == right.x && left.position == right.position);
    stops
}

fn text_doc_range(primitive: &Primitive) -> Option<(i64, i64)> {
    match primitive {
        Primitive::Text(text) => Some((text.attrs.doc_start?, text.attrs.doc_end?)),
        Primitive::GlyphRun(run) if !run.glyphs.is_empty() => {
            Some((run.attrs.doc_start?, run.attrs.doc_end?))
        }
        _ => None,
    }
}

fn text_hit(primitive: &Primitive) -> Option<TextHit<'_>> {
    match primitive {
        Primitive::Text(t) => {
            let (Some(ds), Some(de)) = (t.attrs.doc_start, t.attrs.doc_end) else {
                return None;
            };
            #[cfg(any())]
            TEXT_HIT_BUILD_COUNT.with(|count| count.set(count.get() + 1));
            let fp = font_px(&t.font);
            let baseline = t.baseline_y.as_f64().unwrap_or(0.0);
            let x = t.x.as_f64().unwrap_or(0.0);
            let width = t.width.as_f64().unwrap_or(0.0);
            Some(TextHit {
                attrs: &t.attrs,
                x,
                width,
                baseline,
                top: baseline - fp,
                bottom: baseline + fp * 0.25,
                doc_start: ds,
                doc_end: de,
                stops_source: StopsSource::Text(t),
                caret_stops: StopsCell::Own(std::cell::OnceCell::new()),
            })
        }
        Primitive::GlyphRun(g) => {
            let (Some(ds), Some(de)) = (g.attrs.doc_start, g.attrs.doc_end) else {
                return None;
            };
            if g.glyphs.is_empty() {
                return None;
            }
            #[cfg(any())]
            TEXT_HIT_BUILD_COUNT.with(|count| count.set(count.get() + 1));
            let fp = g.size;
            // Bounds use glyph positions and advances; marks sit above the base baseline.
            let baseline = g
                .glyphs
                .iter()
                .map(|gl| gl.y)
                .fold(f64::NEG_INFINITY, f64::max);
            let min_x = g.glyphs.iter().map(|gl| gl.x).fold(f64::INFINITY, f64::min);
            let right = g
                .glyphs
                .iter()
                .map(|gl| gl.x + gl.advance)
                .fold(f64::NEG_INFINITY, f64::max);
            let width = (right - min_x).max(0.0);
            let rtl = is_rtl(&g.attrs, g.rtl);
            Some(TextHit {
                attrs: &g.attrs,
                x: min_x,
                width,
                baseline,
                top: baseline - fp,
                bottom: baseline + fp * 0.25,
                doc_start: ds,
                doc_end: de,
                stops_source: StopsSource::Glyphs {
                    text: &g.text,
                    glyphs: &g.glyphs,
                    rtl,
                },
                caret_stops: StopsCell::Own(std::cell::OnceCell::new()),
            })
        }
        _ => None,
    }
}

fn text_hits(prims: &[Primitive]) -> Vec<TextHit<'_>> {
    prims.iter().filter_map(text_hit).collect()
}

fn position_in_run(hit: &TextHit<'_>, x: f64) -> i64 {
    let stops = hit.stops();
    let mut best = stops.stops.first().copied().unwrap_or(CaretStop {
        x: hit.x,
        position: stops.doc_start,
    });
    let mut best_distance = (x - best.x).abs();
    for stop in stops.stops.iter().copied().skip(1) {
        let distance = (x - stop.x).abs();
        if distance < best_distance - CARET_MIDPOINT_EPSILON
            || ((distance - best_distance).abs() <= CARET_MIDPOINT_EPSILON && stop.x > best.x)
        {
            best = stop;
            best_distance = distance;
        }
    }
    best.position + (hit.doc_start - stops.doc_start)
}

fn x_at_position(hit: &TextHit<'_>, position: i64) -> f64 {
    let stops = hit.stops();
    let position = position - (hit.doc_start - stops.doc_start);
    stops
        .stops
        .iter()
        .min_by(|left, right| {
            (left.position - position)
                .abs()
                .cmp(&(right.position - position).abs())
                .then(left.x.total_cmp(&right.x))
        })
        .map_or(hit.x, |stop| stop.x)
}

fn position_and_distance(hit: &TextHit<'_>, x: f64) -> (f64, i64) {
    if x < hit.x {
        (hit.x - x, position_in_run(hit, hit.x))
    } else if x > hit.x + hit.width {
        (
            x - (hit.x + hit.width),
            position_in_run(hit, hit.x + hit.width),
        )
    } else {
        (0.0, position_in_run(hit, x))
    }
}

fn position_for_hits<'hit, 'data>(
    hits: impl IntoIterator<Item = &'hit TextHit<'data>>,
    x: f64,
) -> Option<i64>
where
    'data: 'hit,
{
    let mut best: Option<(f64, i64)> = None;
    for hit in hits {
        let candidate = position_and_distance(hit, x);
        if best.is_none_or(|current| candidate.0 < current.0) {
            best = Some(candidate);
        }
    }
    best.map(|(_, position)| position)
}

/// Whether two runs belong to the same visual line, checked from strongest to
/// weakest identity and ending at document adjacency.
fn same_line_owner(left: &TextHit<'_>, right: &TextHit<'_>) -> bool {
    #[cfg(any())]
    LINE_OWNER_COMPARE_COUNT.with(|count| count.set(count.get() + 1));
    match (&left.attrs.table, &right.attrs.table) {
        (Some(left), Some(right)) if left.table_id != right.table_id => return false,
        (Some(_), None) | (None, Some(_)) => return false,
        _ => {}
    }
    match (&left.attrs.cell, &right.attrs.cell) {
        (Some(left), Some(right))
            if left.row != right.row || left.col != right.col || left.cell_id != right.cell_id =>
        {
            return false;
        }
        (Some(_), None) | (None, Some(_)) => return false,
        _ => {}
    }
    if left.attrs.line_index != right.attrs.line_index
        && (left.attrs.line_index.is_some() || right.attrs.line_index.is_some())
    {
        return false;
    }
    if left.attrs.para_id.is_some() || right.attrs.para_id.is_some() {
        return left.attrs.para_id == right.attrs.para_id;
    }
    if left.attrs.block_key.is_some() || right.attrs.block_key.is_some() {
        return left.attrs.block_key == right.attrs.block_key;
    }
    if left.attrs.block_id.is_some() || right.attrs.block_id.is_some() {
        return left.attrs.block_id == right.attrs.block_id;
    }
    left.doc_end == right.doc_start
}

struct VisualLine<'a> {
    page_index: usize,
    column_index: usize,
    hits: Vec<TextHit<'a>>,
}

impl VisualLine<'_> {
    fn contains_position(&self, position: i64) -> bool {
        self.hits
            .iter()
            .any(|hit| position >= hit.doc_start && position <= hit.doc_end)
    }

    fn center(&self) -> f64 {
        let top = self
            .hits
            .iter()
            .map(|hit| hit.top)
            .fold(f64::INFINITY, f64::min);
        let bottom = self
            .hits
            .iter()
            .map(|hit| hit.bottom)
            .fold(f64::NEG_INFINITY, f64::max);
        (top + bottom) / 2.0
    }

    fn position_at_x(&self, x: f64) -> i64 {
        position_for_hits(&self.hits, x).expect("a visual line has at least one hit")
    }

    fn distance_at_x(&self, x: f64) -> f64 {
        self.hits
            .iter()
            .map(|hit| position_and_distance(hit, x).0)
            .fold(f64::INFINITY, f64::min)
    }

    fn left(&self) -> f64 {
        self.hits
            .iter()
            .map(|hit| hit.x)
            .fold(f64::INFINITY, f64::min)
    }

    fn table_cell(&self) -> Option<(&str, &TableCellRef)> {
        let attrs = &self.hits.first()?.attrs;
        Some((&attrs.table.as_ref()?.table_id, attrs.cell.as_ref()?))
    }
}

#[derive(PartialEq, Eq, Hash)]
enum LineOwner<'a> {
    Para(&'a str),
    BlockKey(&'a str),
    BlockId(&'a Number),
}

#[derive(PartialEq, Eq, Hash)]
struct LineKey<'a> {
    column_index: usize,
    table_id: Option<&'a str>,
    cell: Option<(u64, u64, Option<&'a str>)>,
    line_index: u64,
    owner: LineOwner<'a>,
}

/// Hashable line identity, mirroring [`same_line_owner`]. `None` when grouping
/// falls back to baseline proximity or doc adjacency, which only a scan settles.
fn line_key(attrs: &DocAttrs, column_index: usize) -> Option<LineKey<'_>> {
    let owner = if let Some(para_id) = attrs.para_id.as_deref() {
        LineOwner::Para(para_id)
    } else if let Some(block_key) = attrs.block_key.as_deref() {
        LineOwner::BlockKey(block_key)
    } else {
        LineOwner::BlockId(attrs.block_id.as_ref()?)
    };
    Some(LineKey {
        column_index,
        table_id: attrs.table.as_ref().map(|table| table.table_id.as_str()),
        cell: attrs
            .cell
            .as_ref()
            .map(|cell| (cell.row, cell.col, cell.cell_id.as_deref())),
        line_index: attrs.line_index?,
        owner,
    })
}

fn line_accepts_hit(line: &VisualLine<'_>, column_index: usize, hit: &TextHit<'_>) -> bool {
    line.column_index == column_index
        && line.hits.first().is_some_and(|previous| {
            same_line_owner(previous, hit)
                && (previous.attrs.line_index.is_some()
                    || (previous.baseline - hit.baseline).abs() <= LINE_CENTER_EPSILON)
        })
}

fn visual_lines(dl: &DisplayList, page_range: Range<usize>) -> Vec<VisualLine<'_>> {
    let mut lines: Vec<VisualLine<'_>> = Vec::new();
    for page_index in page_range {
        let Some(page) = dl.pages.get(page_index) else {
            continue;
        };
        // Keyed lines resolve by identity; only hits without one (no block
        // identity, or no line index) scan, and they can only ever match
        // another unkeyed line.
        let mut keyed_lines: HashMap<LineKey<'_>, usize> = HashMap::new();
        let mut unkeyed_lines: Vec<usize> = Vec::new();
        for hit in text_hits(&page.primitives) {
            let center_x = hit.x + hit.width / 2.0;
            let column_index = page
                .column_bounds
                .iter()
                .position(|bounds| {
                    let x = bounds.x.as_f64().unwrap_or(0.0);
                    let width = bounds.width.as_f64().unwrap_or(0.0);
                    center_x >= x && center_x <= x + width
                })
                .unwrap_or(0);
            let key = line_key(hit.attrs, column_index);
            let matching_line = match &key {
                Some(key) => keyed_lines.get(key).copied(),
                None => unkeyed_lines
                    .iter()
                    .copied()
                    .find(|index| line_accepts_hit(&lines[*index], column_index, &hit)),
            };
            if let Some(index) = matching_line {
                lines[index].hits.push(hit);
            } else {
                match key {
                    Some(key) => {
                        keyed_lines.insert(key, lines.len());
                    }
                    None => unkeyed_lines.push(lines.len()),
                }
                lines.push(VisualLine {
                    page_index,
                    column_index,
                    hits: vec![hit],
                });
            }
        }
    }
    lines.sort_by(|left, right| {
        left.page_index
            .cmp(&right.page_index)
            .then(left.column_index.cmp(&right.column_index))
            .then(left.center().total_cmp(&right.center()))
            .then(left.left().total_cmp(&right.left()))
    });
    lines
}

fn same_cell(left: &TableCellRef, right: &TableCellRef) -> bool {
    left.row == right.row && left.col == right.col && left.cell_id == right.cell_id
}

fn cells_share_row(left: &TableCellRef, right: &TableCellRef) -> bool {
    let left_end = left.row.saturating_add(left.row_span);
    let right_end = right.row.saturating_add(right.row_span);
    left.row < right_end && right.row < left_end
}

fn table_row_target(
    lines: &[VisualLine<'_>],
    table_id: &str,
    row: u64,
    direction: VerticalDirection,
    goal_x: f64,
) -> Option<usize> {
    let candidates: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter_map(|(index, line)| {
            line.table_cell()
                .filter(|(candidate_table, cell)| *candidate_table == table_id && cell.row == row)
                .map(|_| index)
        })
        .collect();
    let seed = candidates.iter().copied().min_by(|left, right| {
        lines[*left]
            .distance_at_x(goal_x)
            .total_cmp(&lines[*right].distance_at_x(goal_x))
    })?;
    let (_, selected_cell) = lines[seed].table_cell()?;
    candidates
        .into_iter()
        .filter(|index| {
            lines[*index]
                .table_cell()
                .is_some_and(|(_, cell)| same_cell(cell, selected_cell))
        })
        .min_by(|left, right| match direction {
            VerticalDirection::Down => lines[*left].center().total_cmp(&lines[*right].center()),
            VerticalDirection::Up => lines[*right].center().total_cmp(&lines[*left].center()),
        })
}

fn adjacent_visual_line(
    lines: &[VisualLine<'_>],
    current: usize,
    direction: VerticalDirection,
    goal_x: f64,
) -> Option<usize> {
    let current_table = lines[current].table_cell();
    let mut candidate = current;
    loop {
        candidate = match direction {
            VerticalDirection::Up => candidate.checked_sub(1)?,
            VerticalDirection::Down => candidate
                .checked_add(1)
                .filter(|index| *index < lines.len())?,
        };
        let candidate_table = lines[candidate].table_cell();
        match (current_table, candidate_table) {
            (Some((current_id, current_cell)), Some((candidate_id, candidate_cell)))
                if current_id == candidate_id =>
            {
                if same_cell(current_cell, candidate_cell) {
                    return Some(candidate);
                }
                if cells_share_row(current_cell, candidate_cell) {
                    continue;
                }
                return table_row_target(lines, current_id, candidate_cell.row, direction, goal_x);
            }
            (None, Some((table_id, cell))) => {
                return table_row_target(lines, table_id, cell.row, direction, goal_x);
            }
            _ => return Some(candidate),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerticalDirection {
    Up,
    Down,
}

impl VerticalDirection {
    fn parse(direction: &str) -> Result<Self, String> {
        match direction {
            "up" => Ok(Self::Up),
            "down" => Ok(Self::Down),
            other => Err(format!("unknown vertical direction {other:?}")),
        }
    }
}

/// Where a vertical caret move lands, plus the sticky x it should keep.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VerticalMove {
    pub position: i64,
    pub goal_x: f64,
}

/// Moves the caret one visual line up or down, holding `goal_x` so a run of
/// moves through short lines does not creep inwards.
///
/// Only the caret's page and its immediate neighbours are scanned, so a move
/// can cross a page boundary without walking the whole document. Table cells
/// are traversed cell-first: the next line in the same cell wins, lines in
/// sibling cells of the same row are skipped over, and leaving the cell targets
/// the nearest line of the adjoining row by `goal_x`. When no line lies in the
/// requested direction the position is returned unchanged.
pub fn vertical_move(
    dl: &DisplayList,
    position: i64,
    direction: VerticalDirection,
    goal_x: Option<f64>,
) -> Option<VerticalMove> {
    let caret = caret_rect(dl, position)?;
    let goal_x = goal_x.filter(|x| x.is_finite()).unwrap_or(caret.x);
    let first_page = caret.page_index.saturating_sub(1);
    let last_page = caret.page_index.saturating_add(2).min(dl.pages.len());
    let lines = visual_lines(dl, first_page..last_page);
    let caret_center = caret.y + caret.height / 2.0;
    let current = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.page_index == caret.page_index && line.contains_position(position))
        .min_by(|(_, left), (_, right)| {
            (left.center() - caret_center)
                .abs()
                .total_cmp(&(right.center() - caret_center).abs())
        })
        .map(|(index, _)| index)?;
    let target = adjacent_visual_line(&lines, current, direction, goal_x);
    Some(VerticalMove {
        position: target.map_or(position, |index| lines[index].position_at_x(goal_x)),
        goal_x,
    })
}

/// Body-only point resolution, in the order described on the module.
/// Region-aware callers use [`hit_test_regions`].
pub fn hit_test(dl: &DisplayList, page_index: usize, x: f64, y: f64) -> Option<i64> {
    let page = dl.pages.get(page_index)?;
    resolve_point(&page.primitives, in_typeable_area(page, x, y), x, y).pos
}

/// What a resolved point landed on: the caret position, plus the thing under
/// the pointer that earned it.
struct PointResolution {
    pos: Option<i64>,
    target: HoverTarget,
    direct: bool,
}

/// What sits under a point, for pointer-cursor feedback.
#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum HoverTarget {
    /// typeable text — a run's own box, or the typeable area around it
    #[serde(rename = "text")]
    Text,
    /// a selectable picture, which a click selects instead of typing into
    #[serde(rename = "image")]
    Image,
    #[serde(rename = "none")]
    None,
}

fn in_bounds(bounds: &DisplayBounds, x: f64, y: f64) -> bool {
    let left = bounds.x.as_f64().unwrap_or(0.0);
    let top = bounds.y.as_f64().unwrap_or(0.0);
    x >= left
        && x <= left + bounds.width.as_f64().unwrap_or(0.0)
        && y >= top
        && y <= top + bounds.height.as_f64().unwrap_or(0.0)
}

/// Whether a body point lies in the page's typeable area: the authored content
/// box, so a column gutter counts like the columns it separates. Column boxes
/// are the fallback for a list without a content box, and neither degrades to
/// the runs alone.
///
/// Deliberately blind to content positioned OUTSIDE the content box — a
/// floating text box in a margin. Its glyphs still read as text (a run's own
/// box is tested first), but the blank tail of its lines does not, since no
/// container rect for it exists in the display list. That under-claims, never
/// over-claims: the cursor is an arrow where a click would still type.
fn in_typeable_area(page: &DisplayPage, x: f64, y: f64) -> bool {
    match &page.content_bounds {
        Some(bounds) => in_bounds(bounds, x, y),
        None => page.column_bounds.iter().any(|c| in_bounds(c, x, y)),
    }
}

/// Whether a point lies in a note area — the vertical `[y, y + height]` test a
/// header/footer band gets. An area stating no band, or a zero-height one, owns
/// no point: the list does not say where its notes paint, so claiming the
/// region would route a click out of the body with nowhere to send it.
fn in_note_area(area: &NoteRegion, x: f64, y: f64) -> bool {
    let px = |value: &Option<Number>| value.as_ref().and_then(Number::as_f64);
    let (Some(top), Some(height)) = (px(&area.y), px(&area.height)) else {
        return false;
    };
    let across = match (px(&area.x), px(&area.width)) {
        (Some(left), Some(width)) => x >= left && x <= left + width,
        _ => true,
    };
    height > 0.0 && y >= top && y <= top + height && across
}

/// Whether the topmost image under the point is one a click would select.
/// Mirrors `displayListImages.ts`: reverse paint order, and no document
/// position means nothing selects it (a picture watermark), so text painted
/// over such an image stays readable through it.
fn over_selectable_image<'a>(
    prims: &[Primitive],
    candidates: impl DoubleEndedIterator<Item = (usize, &'a Primitive)>,
    x: f64,
    y: f64,
) -> bool {
    candidates
        .rev()
        .find_map(|(index, primitive)| match primitive {
            Primitive::Image(img) => {
                let (ix, iy) = (img.x.as_f64().unwrap_or(0.0), img.y.as_f64().unwrap_or(0.0));
                let (iw, ih) = (img.w.as_f64().unwrap_or(0.0), img.h.as_f64().unwrap_or(0.0));
                (x >= ix && x <= ix + iw && y >= iy && y <= iy + ih)
                    .then_some(img.attrs.doc_start.is_some())
            }
            Primitive::Shape(shape)
                if shape_can_hit(shape) && shape_contains_point(shape, x, y) =>
            {
                shape_doc_start(&prims[..index], shape).map(|_| true)
            }
            _ => None,
        })
        .unwrap_or(false)
}

fn is_connector(shape: &ShapePrimitive) -> bool {
    shape
        .attrs
        .image_shape_type
        .as_deref()
        .is_some_and(exav_render_ooxml::ooxml_drawingml::is_corrected_connector_preset)
}

fn shape_doc_start(preceding: &[Primitive], shape: &ShapePrimitive) -> Option<i64> {
    shape.attrs.doc_start.or_else(|| {
        let mut child = shape.attrs.block_key.as_deref()?;
        if !is_connector(shape) || !child.contains(":child:") {
            return None;
        }
        preceding.iter().rev().find_map(|primitive| {
            let Primitive::Shape(owner) = primitive else {
                return None;
            };
            let key = owner.attrs.block_key.as_deref()?;
            if !child.strip_prefix(key)?.starts_with(":child:") {
                return None;
            }
            child = key;
            owner.attrs.doc_start
        })
    })
}

fn shape_can_hit(shape: &ShapePrimitive) -> bool {
    is_connector(shape)
        || (shape.attrs.inline_shape_atom == Some(true)
            && (!shape
                .attrs
                .drawing_scene
                .as_ref()
                .is_some_and(|scene| scene.get("root").is_some_and(connector_group))
                || shape_fill_paints(shape)))
}

fn connector_group(node: &Value) -> bool {
    node.get("children")
        .and_then(Value::as_array)
        .is_some_and(|children| {
            !children.is_empty()
                && children.iter().all(|child| {
                    child
                        .pointer("/shape/shapeType")
                        .and_then(Value::as_str)
                        .is_some_and(exav_render_ooxml::ooxml_drawingml::is_corrected_connector_preset)
                        || connector_group(child)
                })
        })
}

fn shape_contains_point(shape: &ShapePrimitive, x: f64, y: f64) -> bool {
    if is_connector(shape) {
        return connector::contains(shape, x, y, 3.0);
    }
    let px = |number: &Number| number.as_f64().unwrap_or(0.0);
    let (sx, sy, w, h) = (px(&shape.x), px(&shape.y), px(&shape.w), px(&shape.h));
    x >= sx && x <= sx + w && y >= sy && y <= sy + h
}

/// The shared point resolver over one primitive list — a page body or a single
/// header/footer band, both of which use page coordinates. `typeable` says the
/// point is in the region's typeable area (false for a band, which has no
/// content box); it widens the target only, never the position.
fn resolve_point(prims: &[Primitive], typeable: bool, x: f64, y: f64) -> PointResolution {
    resolve_point_in(prims, prims.iter().enumerate(), typeable, x, y)
}

fn resolve_point_in<'a>(
    prims: &[Primitive],
    candidates: impl DoubleEndedIterator<Item = (usize, &'a Primitive)> + Clone,
    typeable: bool,
    x: f64,
    y: f64,
) -> PointResolution {
    // outranks text for the CURSOR only: the pointer path selects an image
    // before it asks for a position, so position resolution keeps its own order
    let image_target = over_selectable_image(prims, candidates.clone(), x, y);
    let hits: Vec<_> = candidates
        .clone()
        .filter_map(|(_, p)| text_hit(p))
        .collect();
    // What the point earns once no run claims it. An area with no positionable
    // text is not typeable whatever it encloses: such a click is answered with
    // the document's end.
    let target = if image_target {
        HoverTarget::Image
    } else if typeable && !hits.is_empty() {
        HoverTarget::Text
    } else {
        HoverTarget::None
    };

    // 1. direct hit on a text primitive's box, in paint order
    for h in &hits {
        if h.width <= 0.0 {
            continue;
        }
        if x >= h.x && x <= h.x + h.width && y >= h.top - BAND_SLACK && y <= h.bottom + BAND_SLACK {
            return PointResolution {
                pos: Some(position_in_run(h, x)),
                target: if image_target {
                    HoverTarget::Image
                } else {
                    HoverTarget::Text
                },
                direct: true,
            };
        }
    }

    // 2. direct hit on an image with a doc position (caret parks before it).
    // Only the topmost image decides the target, so an unselectable one over
    // this leaves the area's answer standing.
    for (index, p) in candidates {
        match p {
            Primitive::Image(img) => {
                let Some(ds) = img.attrs.doc_start else {
                    continue;
                };
                let (ix, iy) = (img.x.as_f64().unwrap_or(0.0), img.y.as_f64().unwrap_or(0.0));
                let (iw, ih) = (img.w.as_f64().unwrap_or(0.0), img.h.as_f64().unwrap_or(0.0));
                if x >= ix && x <= ix + iw && y >= iy && y <= iy + ih {
                    return PointResolution {
                        pos: Some(ds),
                        target,
                        direct: true,
                    };
                }
            }
            Primitive::Shape(shape) => {
                if shape_can_hit(shape)
                    && shape_contains_point(shape, x, y)
                    && let Some(ds) = shape_doc_start(&prims[..index], shape)
                {
                    return PointResolution {
                        pos: Some(ds),
                        target,
                        direct: true,
                    };
                }
            }
            _ => {}
        }
    }

    if hits.is_empty() {
        return PointResolution {
            pos: None,
            target,
            direct: false,
        };
    }

    // 3. nearest line by vertical center distance (blank-line markers included)
    let mut best_center = f64::INFINITY;
    for h in &hits {
        let center = (h.top + h.bottom) / 2.0;
        let d = (y - center).abs();
        if d < best_center {
            best_center = d;
        }
    }
    // collect the hits on that nearest band (same center within epsilon)
    let mut line: Vec<&TextHit> = Vec::new();
    for h in &hits {
        let center = (h.top + h.bottom) / 2.0;
        if ((y - center).abs() - best_center).abs() < 0.5 {
            line.push(h);
        }
    }

    // 4. nearest primitive on the line; inside -> interpolate, outside -> snap
    // to the closer edge's position
    PointResolution {
        pos: position_for_hits(line.iter().copied(), x),
        target,
        direct: false,
    }
}

/// Which part of the page owns a point, the position inside that part's
/// document, and what sits under the pointer. For `header` / `footer` the
/// position addresses the header/footer document identified by `rId`, and for
/// `footnote` / `endnote` the note story named by `noteId` — never the body
/// document, so the caller must route the resulting selection to that editor.
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RegionHit {
    pub region: HitRegion,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub r_id: Option<String>,
    /// note whose story the position addresses (`fn:{id}` / `en:{id}`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note_id: Option<i64>,
    pub pos: Option<i64>,
    pub target: HoverTarget,
}

#[derive(Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitRegion {
    #[serde(rename = "body")]
    Body,
    #[serde(rename = "header")]
    Header,
    #[serde(rename = "footer")]
    Footer,
    #[serde(rename = "footnote")]
    Footnote,
    #[serde(rename = "endnote")]
    Endnote,
}

/// A scoped query's address: the page part, plus the instance of it that owns
/// the document the positions belong to. A header/footer part is named by its
/// `rId`, and `None` matches any band of the kind, since the same part paints
/// on every page using it. A note is named by its id, which is never optional:
/// two notes are two unrelated documents whose positions must not mix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionScope<'a> {
    Body,
    Header(Option<&'a str>),
    Footer(Option<&'a str>),
    Footnote(i64),
    Endnote(i64),
}

impl RegionScope<'_> {
    fn region(self) -> HitRegion {
        match self {
            Self::Body => HitRegion::Body,
            Self::Header(_) => HitRegion::Header,
            Self::Footer(_) => HitRegion::Footer,
            Self::Footnote(_) => HitRegion::Footnote,
            Self::Endnote(_) => HitRegion::Endnote,
        }
    }
}

/// parse the scope used at the JSON/wasm boundary: `region` is the string twin
/// of [`HitRegion`]'s serde rename and `part_id` names the instance — a
/// header/footer `rId` (empty ⇒ any band of the kind) or a note id. Shared by
/// the JSON-arg and session-handle range-rect exports.
pub fn parse_region_scope<'a>(region: &str, part_id: &'a str) -> Result<RegionScope<'a>, String> {
    let r_id = (!part_id.is_empty()).then_some(part_id);
    let note_id = || {
        part_id
            .parse::<i64>()
            .map_err(|_| format!("region {region:?} needs a note id, got {part_id:?}"))
    };
    match region {
        "body" => Ok(RegionScope::Body),
        "header" => Ok(RegionScope::Header(r_id)),
        "footer" => Ok(RegionScope::Footer(r_id)),
        "footnote" => Ok(RegionScope::Footnote(note_id()?)),
        "endnote" => Ok(RegionScope::Endnote(note_id()?)),
        other => Err(format!("unknown region {other:?}")),
    }
}

/// One note's primitives inside a page's note area, with the id naming the
/// `fn:{id}` / `en:{id}` story its positions belong to.
struct NoteStory<'a> {
    id: i64,
    primitives: &'a [Primitive],
}

/// The kind string an area paints under, defaulting like the display-list
/// emitter does when the layout left it unstated. Note paint-group ids are
/// built from it, so the two must agree.
fn note_kind(area: &NoteRegion) -> &str {
    area.kind.as_deref().unwrap_or("footnote")
}

fn note_region(area: &NoteRegion) -> HitRegion {
    if note_kind(area) == "endnote" {
        HitRegion::Endnote
    } else {
        HitRegion::Footnote
    }
}

/// The stories an area stacks, in paint order: one note's primitives are
/// emitted contiguously under its paint-group id, so each story is one span of
/// them. A primitive with no attrs to carry a group — a paragraph or table
/// border line — belongs to the note it sits inside and must not end a span;
/// one naming no listed note does end it, being the area's own chrome.
fn note_stories(area: &NoteRegion) -> Vec<NoteStory<'_>> {
    /// The span being accumulated: its note, and where the span starts.
    #[derive(Clone, Copy)]
    struct OpenSpan {
        id: i64,
        start: usize,
    }

    let kind = note_kind(area);
    let mut stories = Vec::new();
    let mut open: Option<OpenSpan> = None;
    for (index, primitive) in area.primitives.iter().enumerate() {
        let Some(attrs) = doc_attrs(primitive) else {
            continue;
        };
        let id = attrs.group_id.as_deref().and_then(|group| {
            area.note_ids
                .iter()
                .copied()
                .find(|id| note_group_id(kind, *id) == group)
        });
        if id == open.map(|span| span.id) {
            continue;
        }
        if let Some(span) = open {
            stories.push(NoteStory {
                id: span.id,
                primitives: &area.primitives[span.start..index],
            });
        }
        open = id.map(|id| OpenSpan { id, start: index });
    }
    if let Some(span) = open {
        stories.push(NoteStory {
            id: span.id,
            primitives: &area.primitives[span.start..],
        });
    }
    stories
}

/// Squared distance from a point to the nearest text box of a primitive list,
/// zero inside one and infinite for a list painting no text. Both axes count:
/// a note area lays its notes out in columns it starts at the same vertical
/// position, so two of them can share a band and only `x` tells them apart.
fn text_box_distance_squared(prims: &[Primitive], x: f64, y: f64) -> f64 {
    text_hits(prims)
        .iter()
        .map(|hit| {
            let dx = (hit.x - x).max(x - (hit.x + hit.width)).max(0.0);
            let dy = (hit.top - y).max(y - hit.bottom).max(0.0);
            dx * dx + dy * dy
        })
        .fold(f64::INFINITY, f64::min)
}

/// Whether `primitive` carries a document position and paints its hit box at
/// the point, inside its clip as the canvas and raster painters draw it.
fn painted_body_hit_at(primitive: &Primitive, preceding: &[Primitive], x: f64, y: f64) -> bool {
    if let Primitive::Shape(shape) = primitive
        && is_connector(shape)
    {
        return connector::contains(shape, x, y, 0.0)
            && shape_doc_start(preceding, shape).is_some();
    }
    let Some(attrs) = doc_attrs(primitive) else {
        return false;
    };
    if attrs.doc_start.is_none() {
        return false;
    }
    // The canvas multiplies the primitive's opacity with its group's, which it applies only
    // inside a clip: either at zero paints nothing.
    let transparent =
        |opacity: Option<&Number>| opacity.and_then(Number::as_f64).is_some_and(|o| o <= 0.0);
    let own_opacity = match primitive {
        Primitive::Image(img) => img.opacity.as_ref(),
        Primitive::Text(text) => text.opacity.as_ref(),
        Primitive::GlyphRun(run) => run.opacity.as_ref(),
        _ => None,
    };
    let group = attrs.clip_group.as_ref();
    let group_clip = group.and_then(|group| group.clip.as_ref());
    if (group_clip.is_some() && transparent(group.and_then(|group| group.opacity.as_ref())))
        || transparent(own_opacity)
        || transparent(attrs.primitive_opacity.as_ref())
    {
        return false;
    }
    let paints = match primitive {
        Primitive::Text(text) => !js_blank(&text.text) && !text_fill_none(attrs),
        Primitive::GlyphRun(run) => {
            !run.glyphs.is_empty() && !js_blank(&run.text) && !text_fill_none(attrs)
        }
        Primitive::Shape(shape) => shape_fill_paints(shape),
        _ => true,
    };
    if !paints {
        return false;
    }
    if let Some(clip) = group_clip {
        let px = |value: &Option<Number>| value.as_ref().and_then(Number::as_f64).unwrap_or(0.0);
        let (left, top) = (px(&clip.x), px(&clip.y));
        let (width, height) = (px(&clip.w).max(0.0), px(&clip.h).max(0.0));
        if width <= 0.0
            || height <= 0.0
            || x < left
            || x > left + width
            || y < top
            || y > top + height
        {
            return false;
        }
    }
    if let Some(hit) = text_hit(primitive) {
        let (paint_clip, rotation, scale) = match primitive {
            Primitive::Text(text) => (
                text.paint_clip.as_ref(),
                text.rotation_deg.as_ref(),
                text.horizontal_scale.as_ref(),
            ),
            Primitive::GlyphRun(run) => (
                run.paint_clip.as_ref(),
                run.rotation_deg.as_ref(),
                run.horizontal_scale.as_ref(),
            ),
            _ => (None, None, None),
        };
        // A turned or compressed run paints outside or short of its box.
        if rotation.and_then(Number::as_f64).unwrap_or(0.0) % 360.0 != 0.0
            || scale
                .and_then(Number::as_f64)
                .is_some_and(|scale| scale < 100.0)
        {
            return false;
        }
        if let Some(clip) = paint_clip {
            let left = clip.x.as_ref().and_then(Number::as_f64).unwrap_or(0.0);
            let width = clip.w.as_ref().and_then(Number::as_f64).unwrap_or(0.0);
            if width <= 0.0 || x < left || x > left + width {
                return false;
            }
        }
        let em = hit.baseline - hit.top;
        return hit.width > 0.0
            && x >= hit.x
            && x <= hit.x + hit.width
            && y >= hit.baseline - em * INK_ASCENT_EM
            && y <= hit.baseline + em * INK_DESCENT_EM;
    }
    let (left, top, width, height) = match primitive {
        Primitive::Image(img) => {
            let Some(rect) = image_paint_rect(img) else {
                return false;
            };
            rect
        }
        Primitive::Shape(shape) if attrs.inline_shape_atom == Some(true) => {
            let Some(rect) = shape_fill_rect(shape) else {
                return false;
            };
            rect
        }
        _ => return false,
    };
    width > 0.0 && height > 0.0 && x >= left && x <= left + width && y >= top && y <= top + height
}

/// Whether JavaScript's `trim()` leaves nothing, as the overlay tests a run's text.
fn js_blank(text: &str) -> bool {
    text.chars()
        .all(|c| c == '\u{feff}' || (c.is_whitespace() && c != '\u{85}'))
}

/// A run with no glyph fill: whether its outline paints differs by canvas path, so it covers nothing.
fn text_fill_none(attrs: &DocAttrs) -> bool {
    attrs
        .modern_effects
        .as_deref()
        .and_then(|effects| effects.pointer("/textFill/kind"))
        .and_then(Value::as_str)
        == Some("none")
}

/// The rectangle (left, top, width, height) a shape's fill paints, when its path is
/// exactly an axis-aligned rectangle turned by a multiple of 180 degrees; any other
/// path covers nothing.
fn shape_fill_rect(shape: &ShapePrimitive) -> Option<(f64, f64, f64, f64)> {
    let transform = shape.transform.as_ref();
    let rotation = transform
        .and_then(|transform| transform.rotation.as_ref())
        .and_then(Number::as_f64)
        .unwrap_or(0.0);
    if rotation % 180.0 != 0.0 {
        return None;
    }
    let commands = &shape.geometry_path;
    let end = match commands.last() {
        Some(ShapePathCommand::Close) => commands.len() - 1,
        _ => commands.len(),
    };
    let px = |value: &Number| value.as_f64().unwrap_or(0.0);
    let mut corners = Vec::with_capacity(end);
    for (index, command) in commands[..end].iter().enumerate() {
        match command {
            ShapePathCommand::Move { x, y } if index == 0 => corners.push((px(x), px(y))),
            ShapePathCommand::Line { x, y } if index > 0 => corners.push((px(x), px(y))),
            _ => return None,
        }
    }
    if corners.len() == 5 && corners.first() == corners.last() {
        corners.pop();
    }
    if corners.len() != 4 {
        return None;
    }
    let mut xs: Vec<f64> = corners.iter().map(|corner| corner.0).collect();
    let mut ys: Vec<f64> = corners.iter().map(|corner| corner.1).collect();
    for values in [&mut xs, &mut ys] {
        values.sort_by(f64::total_cmp);
        values.dedup();
    }
    let distinct = (0..4).all(|a| (a + 1..4).all(|b| corners[a] != corners[b]));
    let sides = (0..4).all(|index| {
        let ((x, y), (next_x, next_y)) = (corners[index], corners[(index + 1) % 4]);
        (x == next_x) != (y == next_y)
    });
    let ([x0, x1], [y0, y1]) = (xs.as_slice(), ys.as_slice()) else {
        return None;
    };
    if !distinct || !sides {
        return None;
    }
    let (mut left, mut top, width, height) = (*x0, *y0, x1 - x0, y1 - y0);
    // The canvas turns and flips a shape about its box's center.
    let half_turn = (rotation % 360.0).abs() == 180.0;
    let flip_h = transform.is_some_and(|transform| transform.flip_h);
    let flip_v = transform.is_some_and(|transform| transform.flip_v);
    if flip_h != half_turn {
        left = 2.0 * px(&shape.x) + px(&shape.w) - left - width;
    }
    if flip_v != half_turn {
        top = 2.0 * px(&shape.y) + px(&shape.h) - top - height;
    }
    Some((left, top, width, height))
}

/// The frame an image paints over whole, as the canvas draws it: none for a non-rectangular
/// image, a turn other than a half-turn, or a crop that leaves part of the frame bare.
fn image_paint_rect(img: &ImagePrimitive) -> Option<(f64, f64, f64, f64)> {
    let num = |value: Option<&Number>| value.and_then(Number::as_f64).filter(|v| v.is_finite());
    let shaped = img
        .attrs
        .image_shape_type
        .as_deref()
        .is_some_and(|shape| shape != "rect");
    let turned = num(img.rotation_deg.as_ref()).unwrap_or(0.0) % 180.0 != 0.0;
    let bare = img.crop.as_ref().is_some_and(|crop| {
        !crop_fills_frame(
            crop.left.as_f64(),
            crop.top.as_f64(),
            crop.right.as_f64(),
            crop.bottom.as_f64(),
        )
    });
    if shaped || turned || bare {
        return None;
    }
    let frame = img.attrs.content_frame.as_deref();
    let side = |own: Option<&Number>, outer: &Number| num(own).or(outer.as_f64()).unwrap_or(0.0);
    Some((
        side(frame.and_then(|frame| frame.x.as_ref()), &img.x),
        side(frame.and_then(|frame| frame.y.as_ref()), &img.y),
        side(frame.and_then(|frame| frame.w.as_ref()), &img.w),
        side(frame.and_then(|frame| frame.h.as_ref()), &img.h),
    ))
}

/// Whether a source crop draws over its whole frame: an outset side leaves a gutter.
fn crop_fills_frame(
    left: Option<f64>,
    top: Option<f64>,
    right: Option<f64>,
    bottom: Option<f64>,
) -> bool {
    let side = |value: Option<f64>| value.filter(|v| v.is_finite()).unwrap_or(0.0);
    let (left, top, right, bottom) = (side(left), side(top), side(right), side(bottom));
    left >= 0.0
        && top >= 0.0
        && right >= 0.0
        && bottom >= 0.0
        && left + right < 1.0
        && top + bottom < 1.0
}

/// Whether a shape's fill paints its interior, as the overlay's occlusion check decides it.
fn shape_fill_paints(shape: &ShapePrimitive) -> bool {
    let paint = shape.attrs.fill_paint.as_deref();
    let field = |key: &str| {
        paint
            .and_then(|paint| paint.get(key))
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
    };
    match field("kind") {
        Some("none") => false,
        Some("gradient" | "pattern") => true,
        Some("picture") if field("pictureSrc").is_some() || field("pictureRelId").is_some() => {
            let opaque = paint
                .and_then(|paint| paint.get("pictureOpacity"))
                .and_then(Value::as_f64)
                .is_none_or(|opacity| opacity > 0.0);
            // An inset or a crop past the source paints only part of the shape, tiled fills
            // included: past the tile cap the canvas stretches them.
            let inset = paint
                .and_then(|paint| paint.get("pictureStretchRect"))
                .is_some_and(|rect| {
                    ["left", "top", "right", "bottom"].iter().any(|side| {
                        rect.get(side)
                            .and_then(Value::as_f64)
                            .is_some_and(|v| v > 0.0)
                    })
                });
            let crop = paint.and_then(|paint| paint.get("pictureSrcRect"));
            let side = |key: &str| crop.and_then(|rect| rect.get(key)).and_then(Value::as_f64);
            opaque
                && !inset
                && crop_fills_frame(side("left"), side("top"), side("right"), side("bottom"))
        }
        _ => paint
            .and_then(|paint| paint.get("color"))
            .and_then(Value::as_str)
            .or(shape.fill.as_deref())
            .is_some_and(|fill| !matches!(fill, "" | "transparent" | "none")),
    }
}

/// Direct body hits override header/footer bands; empty band spots activate
/// that part. Note areas resolve against the nearest note story.
pub fn hit_test_regions(dl: &DisplayList, page_index: usize, x: f64, y: f64) -> Option<RegionHit> {
    let page = dl.pages.get(page_index)?;

    let in_band = |r: &HfRegion| -> bool {
        let top = r.y.as_f64().unwrap_or(0.0);
        let bottom = top + r.height.as_f64().unwrap_or(0.0);
        y >= top && y <= bottom
    };

    for (region, band) in [
        (HitRegion::Header, &page.header),
        (HitRegion::Footer, &page.footer),
    ] {
        if let Some(band) = band
            && in_band(band)
        {
            // Only body content painted at the point takes it, and its own position answers.
            let painted: Vec<_> = page
                .primitives
                .iter()
                .enumerate()
                .filter(|(index, primitive)| {
                    painted_body_hit_at(primitive, &page.primitives[..*index], x, y)
                })
                .collect();
            let body = resolve_point_in(&page.primitives, painted.into_iter(), false, x, y);
            if body.direct {
                return Some(RegionHit {
                    region: HitRegion::Body,
                    r_id: None,
                    note_id: None,
                    pos: body.pos,
                    target: body.target,
                });
            }
            let resolved = resolve_point(&band.primitives, false, x, y);
            return Some(RegionHit {
                region,
                r_id: Some(band.r_id.clone()),
                note_id: None,
                pos: resolved.pos,
                target: resolved.target,
            });
        }
    }
    if let Some(area) = page.note_areas.iter().find(|area| in_note_area(area, x, y)) {
        let story = note_stories(area)
            .into_iter()
            .map(|story| (text_box_distance_squared(story.primitives, x, y), story))
            .min_by(|(left, _), (right, _)| left.total_cmp(right))
            .map(|(_, story)| story);
        let primitives = story.as_ref().map_or(&[][..], |story| story.primitives);
        let resolved = resolve_point(primitives, false, x, y);
        return Some(RegionHit {
            region: note_region(area),
            r_id: None,
            note_id: story.map(|story| story.id),
            pos: resolved.pos,
            target: resolved.target,
        });
    }
    let resolved = resolve_point(&page.primitives, in_typeable_area(page, x, y), x, y);
    Some(RegionHit {
        region: HitRegion::Body,
        r_id: None,
        note_id: None,
        pos: resolved.pos,
        target: resolved.target,
    })
}

/// one highlight rectangle of a document range, page-local coordinates
#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RangeRect {
    pub page_index: usize,
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

#[derive(Serialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CaretRect {
    pub page_index: usize,
    pub x: f64,
    pub y: f64,
    pub height: f64,
}

/// append the highlight rects covering `[from, to)` over ONE primitive list (a
/// page body or one HF band — both page-local) to `out`, stamping `page_index`
/// on each. Shared by the body-only [`range_rects`] and the region-aware
/// [`range_rects_in_region`]: per overlapped text primitive a proportional
/// sub-span rect over the line band, a 4px sliver for blank-line markers, and
/// the full box for images inside the range.
fn collect_range_rects(
    prims: &[Primitive],
    page_index: usize,
    from: i64,
    to: i64,
    out: &mut Vec<RangeRect>,
) {
    #[cfg(any())]
    RANGE_RECT_PAGE_VISITS.with(|visits| visits.borrow_mut().push(page_index));
    let pending: Vec<(RectOwner<'_>, RangeRect)> = text_hits(prims)
        .iter()
        .filter_map(|hit| hit_rect(hit, page_index, from, to))
        .collect();
    merge_line_rects(pending, out);
    out.extend(
        prims
            .iter()
            .filter_map(atom_rect)
            .filter(|(start, end, _)| *end > from && *start < to)
            .map(|(_, _, rect)| RangeRect { page_index, ..rect }),
    );
}

/// The rect one text hit contributes to the range `[from, to)`: a proportional sub-span over
/// the line band, or a thin sliver for a blank-line marker inside it.
fn hit_rect<'a>(
    h: &TextHit<'a>,
    page_index: usize,
    from: i64,
    to: i64,
) -> Option<(RectOwner<'a>, RangeRect)> {
    // blank-line marker: zero-length span selects as a thin sliver
    if h.doc_start == h.doc_end {
        return (h.doc_start >= from && h.doc_start < to).then(|| {
            (
                rect_owner(h),
                RangeRect {
                    page_index,
                    x: h.x,
                    y: h.top,
                    width: BLANK_LINE_SELECTION_WIDTH,
                    height: h.bottom - h.top,
                },
            )
        });
    }
    if h.doc_end <= from || h.doc_start >= to {
        return None;
    }
    let start = from.max(h.doc_start).min(h.doc_end);
    let end = to.max(h.doc_start).min(h.doc_end);
    let x0 = x_at_position(h, start);
    let x1 = x_at_position(h, end);
    Some((
        rect_owner(h),
        RangeRect {
            page_index,
            x: x0.min(x1),
            y: h.top,
            // degenerate overlaps keep a 1px floor like lineSpanRect
            width: (x1 - x0).abs().max(1.0),
            height: h.bottom - h.top,
        },
    ))
}

/// The document range and box of an image or inline-shape atom primitive.
fn atom_rect(primitive: &Primitive) -> Option<(i64, i64, RangeRect)> {
    let (attrs, x, y, w, h) = match primitive {
        Primitive::Image(img) => (&img.attrs, &img.x, &img.y, &img.w, &img.h),
        Primitive::Shape(shape) if shape.attrs.inline_shape_atom == Some(true) => {
            (&shape.attrs, &shape.x, &shape.y, &shape.w, &shape.h)
        }
        _ => return None,
    };
    Some((
        attrs.doc_start?,
        attrs.doc_end?,
        RangeRect {
            page_index: 0,
            x: x.as_f64().unwrap_or(0.0),
            y: y.as_f64().unwrap_or(0.0),
            width: w.as_f64().unwrap_or(0.0),
            height: h.as_f64().unwrap_or(0.0),
        },
    ))
}

/// Highlight rects for many ranges of one page-local primitive list (a page body, one band or
/// one note), each answered as [`range_rects_in_region`] answers a single range but without
/// rescanning the list per range.
pub struct RangeRectIndex<'a> {
    page_index: usize,
    /// Text hits by start position, with the widest hit span.
    hits: Vec<TextHit<'a>>,
    widest: i64,
    atoms: Vec<(i64, i64, RangeRect)>,
    widest_atom: i64,
}

impl<'a> RangeRectIndex<'a> {
    pub fn new(prims: &'a [Primitive], page_index: usize) -> Self {
        let mut hits = text_hits(prims);
        hits.sort_by_key(|hit| hit.doc_start);
        let widest = hits
            .iter()
            .map(|hit| hit.doc_end - hit.doc_start)
            .max()
            .unwrap_or(0)
            .max(0);
        let mut atoms: Vec<_> = prims.iter().filter_map(atom_rect).collect();
        atoms.sort_by_key(|(start, ..)| *start);
        let widest_atom = atoms
            .iter()
            .map(|(start, end, _)| end - start)
            .max()
            .unwrap_or(0)
            .max(0);
        Self {
            page_index,
            hits,
            widest,
            atoms,
            widest_atom,
        }
    }

    /// The merged per-line rects covering `[from, to)`.
    pub fn rects(&self, from: i64, to: i64) -> Vec<RangeRect> {
        let mut out = Vec::new();
        if from >= to {
            return out;
        }
        let first = self
            .hits
            .partition_point(|hit| hit.doc_start < from.saturating_sub(self.widest));
        let pending: Vec<_> = self.hits[first..]
            .iter()
            .take_while(|hit| hit.doc_start < to)
            .filter_map(|hit| hit_rect(hit, self.page_index, from, to))
            .collect();
        merge_line_rects(pending, &mut out);
        let first = self
            .atoms
            .partition_point(|(start, ..)| *start < from.saturating_sub(self.widest_atom));
        out.extend(
            self.atoms[first..]
                .iter()
                .take_while(|(start, ..)| *start < to)
                .filter(|(_, end, _)| *end > from)
                .map(|(_, _, rect)| RangeRect {
                    page_index: self.page_index,
                    ..rect.clone()
                }),
        );
        out
    }
}

/// Body range rects for many ranges across a display list's pages, with each page's
/// [`RangeRectIndex`] — its text hits in document order with their caret stops, and its
/// atoms — kept from one query to the next.
///
/// A page reuses what it kept while every input of the index is unchanged: each text hit's
/// box, span and glyph run caret-stop inputs (text, glyph x, advance and cluster,
/// direction), each atom's box and span, and which primitives they come from. Positions
/// may all move by one delta, as they do on the pages after an edit. Any other difference
/// builds the page's index again. Line identity and text primitive caret stops use the
/// queried primitives.
#[derive(Debug, Default)]
pub struct RangeRectPages {
    pages: Vec<Option<KeptRangePage>>,
}

#[derive(Debug)]
struct KeptRangePage {
    /// The queried page's positions minus the kept ones.
    shift: i64,
    /// Text hits in primitive order.
    hits: Vec<KeptHit>,
    /// `hits` by start position, ties in primitive order.
    hits_by_start: Vec<usize>,
    widest: i64,
    /// Atoms in primitive order.
    atoms: Vec<KeptAtom>,
    /// `atoms` by start position, ties in primitive order.
    atoms_by_start: Vec<usize>,
    widest_atom: i64,
    /// Earliest start and latest end.
    reach: (i64, i64),
    /// The glyph run texts and glyphs the kept caret stops were built from.
    texts: String,
    glyphs: Vec<(u64, u64, u32)>,
}

#[derive(Debug)]
struct KeptHit {
    primitive: usize,
    x: f64,
    width: f64,
    baseline: f64,
    top: f64,
    bottom: f64,
    doc_start: i64,
    doc_end: i64,
    /// A glyph run's stop inputs, as ranges of the page's `texts` and `glyphs`.
    glyph_input: Option<(Range<usize>, Range<usize>, bool)>,
    stops: std::cell::OnceCell<RunCaretStops>,
}

#[derive(Debug)]
struct KeptAtom {
    primitive: usize,
    start: i64,
    end: i64,
    rect: RangeRect,
}

fn glyph_key(glyph: &crate::docx_layout::display_list::PlacedGlyph) -> (u64, u64, u32) {
    (glyph.x.to_bits(), glyph.advance.to_bits(), glyph.cluster)
}

impl KeptHit {
    fn view<'a>(&'a self, primitive: &'a Primitive) -> Option<TextHit<'a>> {
        let (attrs, stops_source) = match primitive {
            Primitive::Text(run) => (&run.attrs, StopsSource::Text(run)),
            Primitive::GlyphRun(run) => (
                &run.attrs,
                StopsSource::Glyphs {
                    text: &run.text,
                    glyphs: &run.glyphs,
                    rtl: is_rtl(&run.attrs, run.rtl),
                },
            ),
            _ => return None,
        };
        Some(TextHit {
            attrs,
            x: self.x,
            width: self.width,
            baseline: self.baseline,
            top: self.top,
            bottom: self.bottom,
            doc_start: attrs.doc_start?,
            doc_end: attrs.doc_end?,
            stops_source,
            caret_stops: StopsCell::Kept(&self.stops),
        })
    }
}

impl KeptRangePage {
    fn new(prims: &[Primitive]) -> Self {
        #[cfg(any())]
        KEPT_RANGE_PAGE_BUILD_COUNT.with(|count| count.set(count.get() + 1));
        let mut texts = String::new();
        let mut glyphs = Vec::new();
        let mut hits = Vec::new();
        let mut atoms = Vec::new();
        for (primitive, prim) in prims.iter().enumerate() {
            if let Some(hit) = text_hit(prim) {
                let glyph_input = match hit.stops_source {
                    StopsSource::Glyphs {
                        text,
                        glyphs: run,
                        rtl,
                    } => {
                        let text_range = texts.len()..texts.len() + text.len();
                        texts.push_str(text);
                        let glyph_range = glyphs.len()..glyphs.len() + run.len();
                        glyphs.extend(run.iter().map(glyph_key));
                        Some((text_range, glyph_range, rtl))
                    }
                    StopsSource::Text(_) => None,
                };
                hits.push(KeptHit {
                    primitive,
                    x: hit.x,
                    width: hit.width,
                    baseline: hit.baseline,
                    top: hit.top,
                    bottom: hit.bottom,
                    doc_start: hit.doc_start,
                    doc_end: hit.doc_end,
                    glyph_input,
                    stops: std::cell::OnceCell::new(),
                });
            } else if let Some((start, end, rect)) = atom_rect(prim) {
                atoms.push(KeptAtom {
                    primitive,
                    start,
                    end,
                    rect,
                });
            }
        }
        let mut hits_by_start: Vec<usize> = (0..hits.len()).collect();
        hits_by_start.sort_by_key(|&hit| hits[hit].doc_start);
        let widest = hits
            .iter()
            .map(|hit| hit.doc_end - hit.doc_start)
            .max()
            .unwrap_or(0)
            .max(0);
        let mut atoms_by_start: Vec<usize> = (0..atoms.len()).collect();
        atoms_by_start.sort_by_key(|&atom| atoms[atom].start);
        let widest_atom = atoms
            .iter()
            .map(|atom| atom.end - atom.start)
            .max()
            .unwrap_or(0)
            .max(0);
        let low = hits
            .iter()
            .map(|hit| hit.doc_start)
            .chain(atoms.iter().map(|atom| atom.start))
            .min()
            .unwrap_or(0);
        let high = hits
            .iter()
            .map(|hit| hit.doc_end)
            .chain(atoms.iter().map(|atom| atom.end))
            .max()
            .unwrap_or(0);
        Self {
            shift: 0,
            hits,
            hits_by_start,
            widest,
            atoms,
            atoms_by_start,
            widest_atom,
            reach: (low, high),
            texts,
            glyphs,
        }
    }

    /// Reuse the index for a uniform position shift, resetting text stops for this batch.
    fn refresh(&mut self, prims: &[Primitive]) -> Option<()> {
        let mut delta = None;
        let mut moved = |kept: i64, now: i64| {
            let shift = now.checked_sub(kept)?;
            (*delta.get_or_insert(shift) == shift).then_some(())
        };
        let mut hits = self.hits.iter_mut();
        let mut atoms = self.atoms.iter();
        for (primitive, prim) in prims.iter().enumerate() {
            if let Some(hit) = text_hit(prim) {
                let kept = hits.next()?;
                let same_box = [hit.x, hit.width, hit.baseline, hit.top, hit.bottom]
                    .iter()
                    .zip([kept.x, kept.width, kept.baseline, kept.top, kept.bottom])
                    .all(|(now, kept)| now.to_bits() == kept.to_bits());
                if kept.primitive != primitive
                    || !same_box
                    || hit.doc_end.checked_sub(hit.doc_start)?
                        != kept.doc_end.checked_sub(kept.doc_start)?
                {
                    return None;
                }
                moved(kept.doc_start, hit.doc_start)?;
                match (&kept.glyph_input, hit.stops_source) {
                    (None, StopsSource::Text(_)) => kept.stops = std::cell::OnceCell::new(),
                    (
                        Some((text_range, glyph_range, kept_rtl)),
                        StopsSource::Glyphs { text, glyphs, rtl },
                    ) => {
                        if let Some(stops) = kept.stops.get()
                            && hit.doc_start != stops.doc_start
                        {
                            hit.doc_start.checked_sub(stops.doc_start)?;
                            let len = i64::try_from(text.len()).ok()?;
                            stops.doc_start.checked_add(len)?;
                            hit.doc_start.checked_add(len)?;
                        }
                        if *kept_rtl != rtl
                            || self.texts[text_range.clone()] != *text
                            || glyph_range.len() != glyphs.len()
                            || !self.glyphs[glyph_range.clone()]
                                .iter()
                                .zip(glyphs)
                                .all(|(kept, glyph)| *kept == glyph_key(glyph))
                        {
                            return None;
                        }
                    }
                    _ => return None,
                }
            } else if let Some((start, end, rect)) = atom_rect(prim) {
                let kept = atoms.next()?;
                if kept.primitive != primitive
                    || [kept.rect.x, kept.rect.y, kept.rect.width, kept.rect.height]
                        .map(f64::to_bits)
                        != [rect.x, rect.y, rect.width, rect.height].map(f64::to_bits)
                    || end.checked_sub(start)? != kept.end.checked_sub(kept.start)?
                {
                    return None;
                }
                moved(kept.start, start)?;
            }
        }
        if hits.next().is_some() || atoms.next().is_some() {
            return None;
        }
        self.shift = delta.unwrap_or(0);
        Some(())
    }

    /// The merged per-line rects covering `[from, to)` of the queried positions, `prims`
    /// being the page's primitives the index was checked against.
    fn rects(&self, prims: &[Primitive], page_index: usize, from: i64, to: i64) -> Vec<RangeRect> {
        let mut out = Vec::new();
        if from >= to || to <= self.reach.0 + self.shift || from > self.reach.1 + self.shift {
            return out;
        }
        let first = self.hits_by_start.partition_point(|&hit| {
            self.hits[hit].doc_start + self.shift < from.saturating_sub(self.widest)
        });
        let pending: Vec<_> = self.hits_by_start[first..]
            .iter()
            .map(|&hit| &self.hits[hit])
            .take_while(|hit| hit.doc_start + self.shift < to)
            .filter_map(|hit| hit_rect(&hit.view(prims.get(hit.primitive)?)?, page_index, from, to))
            .collect();
        merge_line_rects(pending, &mut out);
        let first = self.atoms_by_start.partition_point(|&atom| {
            self.atoms[atom].start + self.shift < from.saturating_sub(self.widest_atom)
        });
        out.extend(
            self.atoms_by_start[first..]
                .iter()
                .map(|&atom| &self.atoms[atom])
                .take_while(|atom| atom.start + self.shift < to)
                .filter(|atom| atom.end + self.shift > from)
                .map(|atom| RangeRect {
                    page_index,
                    ..atom.rect.clone()
                }),
        );
        out
    }
}

impl RangeRectPages {
    /// Each `[from, to)` range's body rects across the pages of `pages` that paint
    /// primitives, as [`RangeRectIndex`] answers them page by page in page order.
    pub fn rects(&mut self, pages: &[DisplayPage], ranges: &[(i64, i64)]) -> Vec<Vec<RangeRect>> {
        self.pages.truncate(pages.len());
        self.pages.shrink_to(pages.len().saturating_mul(2));
        self.pages.resize_with(pages.len(), || None);
        for (kept, page) in self.pages.iter_mut().zip(pages) {
            if page.primitives.is_empty() {
                *kept = None;
            } else if kept
                .as_mut()
                .and_then(|kept| kept.refresh(&page.primitives))
                .is_none()
            {
                *kept = Some(KeptRangePage::new(&page.primitives));
            }
        }
        ranges
            .iter()
            .map(|&(from, to)| {
                let (low, high) = (from.min(to), from.max(to));
                self.pages
                    .iter()
                    .zip(pages)
                    .enumerate()
                    .filter_map(|(index, (kept, page))| Some((index, kept.as_ref()?, page)))
                    .flat_map(|(index, kept, page)| kept.rects(&page.primitives, index, low, high))
                    .collect()
            })
            .collect()
    }
}

/// Each note of a page's note area with the primitives it paints.
pub fn note_primitives(area: &NoteRegion) -> Vec<(i64, &[Primitive])> {
    note_stories(area)
        .into_iter()
        .map(|story| (story.id, story.primitives))
        .collect()
}

const LINE_MERGE_BAND_EPSILON: f64 = 1.0;
const LINE_MERGE_GAP: f64 = 2.0;

/// Line identity for band merging, strict variant of [`same_line_owner`]:
/// rects union only within one table cell, line, and block, so bands never
/// bridge adjacent columns or cells that happen to align.
struct RectOwner<'a> {
    table_id: Option<&'a str>,
    cell: Option<(u64, u64, Option<&'a str>)>,
    line_index: Option<u64>,
    para_id: Option<&'a str>,
    block_key: Option<&'a str>,
    block_id: Option<&'a Number>,
    doc_start: i64,
    doc_end: i64,
}

impl RectOwner<'_> {
    fn matches(&self, other: &Self) -> bool {
        self.table_id == other.table_id
            && self.cell == other.cell
            && self.line_index == other.line_index
            && self.para_id == other.para_id
            && self.block_key == other.block_key
            && self.block_id == other.block_id
            && (self.para_id.is_some()
                || self.block_key.is_some()
                || self.block_id.is_some()
                || self.doc_end == other.doc_start
                || other.doc_end == self.doc_start)
    }

    fn absorb(&mut self, other: &Self) {
        self.doc_start = self.doc_start.min(other.doc_start);
        self.doc_end = self.doc_end.max(other.doc_end);
    }
}

fn rect_owner<'a>(hit: &TextHit<'a>) -> RectOwner<'a> {
    let attrs = hit.attrs;
    RectOwner {
        table_id: attrs.table.as_ref().map(|table| table.table_id.as_str()),
        cell: attrs
            .cell
            .as_ref()
            .map(|cell| (cell.row, cell.col, cell.cell_id.as_deref())),
        line_index: attrs.line_index,
        para_id: attrs.para_id.as_deref(),
        block_key: attrs.block_key.as_deref(),
        block_id: attrs.block_id.as_ref(),
        doc_start: hit.doc_start,
        doc_end: hit.doc_end,
    }
}

/// Coalesce one page's text rects into per-line bands: same-owner rects on the
/// same band that touch or nearly touch horizontally union into one. Selection
/// highlights are per line visually, so per-run granularity only multiplies
/// the rect count — a full-document selection must stay O(lines), not O(runs).
fn merge_line_rects(mut pending: Vec<(RectOwner<'_>, RangeRect)>, out: &mut Vec<RangeRect>) {
    pending.sort_by(|a, b| a.1.y.total_cmp(&b.1.y).then(a.1.x.total_cmp(&b.1.x)));
    let mut current: Option<(RectOwner<'_>, RangeRect)> = None;
    for (owner, rect) in pending {
        if let Some((held_owner, held)) = current.as_mut()
            && held_owner.matches(&owner)
            && (rect.y - held.y).abs() <= LINE_MERGE_BAND_EPSILON
            && (rect.height - held.height).abs() <= LINE_MERGE_BAND_EPSILON
            && rect.x <= held.x + held.width + LINE_MERGE_GAP
            && held.x <= rect.x + rect.width + LINE_MERGE_GAP
        {
            let left = held.x.min(rect.x);
            let right = (held.x + held.width).max(rect.x + rect.width);
            held.x = left;
            held.width = right - left;
            held_owner.absorb(&owner);
            continue;
        }
        if let Some((_, held)) = current.take() {
            out.push(held);
        }
        current = Some((owner, rect));
    }
    if let Some((_, held)) = current {
        out.push(held);
    }
}

/// Returns body-document highlight rectangles across all pages.
pub fn range_rects(dl: &DisplayList, from: i64, to: i64) -> Vec<RangeRect> {
    range_rects_in_region(dl, RegionScope::Body, from, to)
}

/// Caret box for a body-document position: the first primitive on the earliest
/// page whose half-open range covers it, or that is an empty run sitting
/// exactly at it.
pub fn caret_rect(dl: &DisplayList, pos: i64) -> Option<CaretRect> {
    for (page_index, page) in dl.pages.iter().enumerate() {
        if let Some(hit) = page.primitives.iter().find_map(|primitive| {
            let (start, end) = text_doc_range(primitive)?;
            if (start == end && pos == start) || (pos >= start && pos < end) {
                text_hit(primitive)
            } else {
                None
            }
        }) {
            return Some(CaretRect {
                page_index,
                x: x_at_position(&hit, pos),
                y: hit.top,
                height: hit.bottom - hit.top,
            });
        }
        if let Some(image) = page.primitives.iter().find_map(|primitive| {
            let Primitive::Image(image) = primitive else {
                return None;
            };
            let (Some(start), Some(end)) = (image.attrs.doc_start, image.attrs.doc_end) else {
                return None;
            };
            (pos >= start && pos < end).then_some(image)
        }) {
            return Some(CaretRect {
                page_index,
                x: image.x.as_f64().unwrap_or(0.0),
                y: image.y.as_f64().unwrap_or(0.0),
                height: image.h.as_f64().unwrap_or(0.0),
            });
        }
        if let Some(shape) = page.primitives.iter().find_map(|primitive| {
            let Primitive::Shape(shape) = primitive else {
                return None;
            };
            if shape.attrs.inline_shape_atom != Some(true) {
                return None;
            }
            let (Some(start), Some(end)) = (shape.attrs.doc_start, shape.attrs.doc_end) else {
                return None;
            };
            (pos >= start && pos < end).then_some(shape)
        }) {
            return Some(CaretRect {
                page_index,
                x: shape.x.as_f64().unwrap_or(0.0),
                y: shape.y.as_f64().unwrap_or(0.0),
                height: shape.h.as_f64().unwrap_or(0.0),
            });
        }
    }
    for (page_index, page) in dl.pages.iter().enumerate().rev() {
        if let Some(image) = page.primitives.iter().rev().find_map(|primitive| {
            let Primitive::Image(image) = primitive else {
                return None;
            };
            let (Some(start), Some(end)) = (image.attrs.doc_start, image.attrs.doc_end) else {
                return None;
            };
            (pos > start && pos <= end).then_some(image)
        }) {
            return Some(CaretRect {
                page_index,
                x: image.x.as_f64().unwrap_or(0.0) + image.w.as_f64().unwrap_or(0.0),
                y: image.y.as_f64().unwrap_or(0.0),
                height: image.h.as_f64().unwrap_or(0.0),
            });
        }
        if let Some(shape) = page.primitives.iter().rev().find_map(|primitive| {
            let Primitive::Shape(shape) = primitive else {
                return None;
            };
            if shape.attrs.inline_shape_atom != Some(true) {
                return None;
            }
            let (Some(start), Some(end)) = (shape.attrs.doc_start, shape.attrs.doc_end) else {
                return None;
            };
            (pos > start && pos <= end).then_some(shape)
        }) {
            return Some(CaretRect {
                page_index,
                x: shape.x.as_f64().unwrap_or(0.0) + shape.w.as_f64().unwrap_or(0.0),
                y: shape.y.as_f64().unwrap_or(0.0),
                height: shape.h.as_f64().unwrap_or(0.0),
            });
        }
        if let Some(hit) = page.primitives.iter().rev().find_map(|primitive| {
            let (start, end) = text_doc_range(primitive)?;
            if pos > start && pos <= end {
                text_hit(primitive)
            } else {
                None
            }
        }) {
            return Some(CaretRect {
                page_index,
                x: x_at_position(&hit, pos),
                y: hit.top,
                height: hit.bottom - hit.top,
            });
        }
    }
    None
}

/// Highlight rectangles for a document range inside one page region — the
/// selection-geometry twin of [`hit_test_regions`]'s scoping.
///
/// [`RegionScope::Body`] behaves exactly like [`range_rects`], since the body
/// is a single document. Otherwise `from` and `to` address the document the
/// scope names — a header/footer part, or a note story — and only the parts
/// matching it contribute. A header/footer part paints on every page using it,
/// so a match yields one rect set per such page, each stamped with its own
/// `page_index`.
/// The document span `[start, end)` holding every body item of `page` that a
/// range query can return a rect for, or `None` when it has none: a body
/// range query that misses the span gets nothing from the page.
pub fn body_range_span(page: &DisplayPage) -> Option<(i64, i64)> {
    let mut span: Option<(i64, i64)> = None;
    let mut cover = |first: i64, second: i64| {
        let (start, end) = (first.min(second), first.max(second));
        let end = if start == end {
            start.saturating_add(1)
        } else {
            end
        };
        span = Some(span.map_or((start, end), |(low, high)| (low.min(start), high.max(end))));
    };
    for hit in text_hits(&page.primitives) {
        cover(hit.doc_start, hit.doc_end);
    }
    for (start, end, _) in page.primitives.iter().filter_map(atom_rect) {
        cover(start, end);
    }
    span
}

/// [`range_rects`] reading only the listed pages, in the order given.
pub fn range_rects_on_pages(
    dl: &DisplayList,
    pages: impl IntoIterator<Item = usize>,
    from: i64,
    to: i64,
) -> Vec<RangeRect> {
    let (from, to) = (from.min(to), from.max(to));
    let mut rects = Vec::new();
    if from == to {
        return rects;
    }
    for page_index in pages {
        if let Some(page) = dl.pages.get(page_index) {
            collect_range_rects(&page.primitives, page_index, from, to, &mut rects);
        }
    }
    rects
}

pub fn range_rects_in_region(
    dl: &DisplayList,
    scope: RegionScope<'_>,
    from: i64,
    to: i64,
) -> Vec<RangeRect> {
    let (from, to) = (from.min(to), from.max(to));
    let mut rects = Vec::new();
    if from == to {
        return rects;
    }

    let band = |band: &HfRegion, r_id: Option<&str>| r_id.is_none_or(|id| id == band.r_id);
    for (page_index, page) in dl.pages.iter().enumerate() {
        let prims: Option<&[Primitive]> = match scope {
            RegionScope::Body => Some(&page.primitives),
            RegionScope::Header(r_id) => page
                .header
                .as_ref()
                .filter(|h| band(h, r_id))
                .map(|h| h.primitives.as_slice()),
            RegionScope::Footer(r_id) => page
                .footer
                .as_ref()
                .filter(|f| band(f, r_id))
                .map(|f| f.primitives.as_slice()),
            RegionScope::Footnote(note_id) | RegionScope::Endnote(note_id) => page
                .note_areas
                .iter()
                .filter(|area| {
                    note_region(area) == scope.region() && area.note_ids.contains(&note_id)
                })
                .flat_map(note_stories)
                .find(|story| story.id == note_id)
                .map(|story| story.primitives),
        };
        if let Some(prims) = prims {
            collect_range_rects(prims, page_index, from, to, &mut rects);
        }
    }

    rects
}

// ---------------------------------------------------------------------------
// JSON boundary (native-testable; the wasm exports in lib.rs wrap these)
// ---------------------------------------------------------------------------

/// `hit_test` over serialized inputs; returns `"null"` or the position as JSON
pub fn hit_test_json(
    display_list: &str,
    page_index: usize,
    x: f64,
    y: f64,
) -> Result<String, String> {
    let dl: DisplayList = serde_json::from_str(display_list).map_err(|e| format!("parse: {e}"))?;
    match hit_test(&dl, page_index, x, y) {
        Some(pos) => Ok(pos.to_string()),
        None => Ok("null".to_string()),
    }
}

pub fn vertical_move_json(
    display_list: &str,
    position: i64,
    direction: &str,
    goal_x: f64,
) -> Result<String, String> {
    let dl: DisplayList = serde_json::from_str(display_list).map_err(|e| format!("parse: {e}"))?;
    let direction = VerticalDirection::parse(direction)?;
    serde_json::to_string(&vertical_move(
        &dl,
        position,
        direction,
        goal_x.is_finite().then_some(goal_x),
    ))
    .map_err(|e| format!("serialize: {e}"))
}

/// `range_rects` over serialized inputs; returns a JSON array of rects
pub fn range_rects_json(display_list: &str, from: i64, to: i64) -> Result<String, String> {
    let dl: DisplayList = serde_json::from_str(display_list).map_err(|e| format!("parse: {e}"))?;
    serde_json::to_string(&range_rects(&dl, from, to)).map_err(|e| format!("serialize: {e}"))
}

pub fn page_window(first: f64, last: f64) -> Option<(usize, usize)> {
    if first.is_nan() || last.is_nan() {
        return None;
    }
    let lo = first.ceil().max(0.0);
    let hi = last.floor();
    if hi < lo {
        return None;
    }
    Some((lo as usize, hi as usize))
}

pub fn range_rects_on_pages_json(
    display_list: &str,
    from: i64,
    to: i64,
    first_page: usize,
    last_page: usize,
) -> Result<String, String> {
    let dl: DisplayList = serde_json::from_str(display_list).map_err(|e| format!("parse: {e}"))?;
    let pages = first_page..last_page.saturating_add(1).min(dl.pages.len());
    serde_json::to_string(&range_rects_on_pages(&dl, pages, from, to))
        .map_err(|e| format!("serialize: {e}"))
}

/// `range_rects_in_region` over serialized inputs. `region` is
/// `"body" | "header" | "footer" | "footnote" | "endnote"`; `part_id` names the
/// instance — the HF part's relationship id (empty ⇒ match any band of the
/// kind) or the note id, and is ignored for `body`. Returns a JSON array of
/// rects, or a `parse:`/`unknown region` error string.
pub fn range_rects_region_json(
    display_list: &str,
    region: &str,
    part_id: &str,
    from: i64,
    to: i64,
) -> Result<String, String> {
    let dl: DisplayList = serde_json::from_str(display_list).map_err(|e| format!("parse: {e}"))?;
    let scope = parse_region_scope(region, part_id)?;
    serde_json::to_string(&range_rects_in_region(&dl, scope, from, to))
        .map_err(|e| format!("serialize: {e}"))
}

/// `hit_test_regions` over serialized inputs; returns
/// `{"region":"body"|"header"|"footer"|"footnote"|"endnote","rId"?,"noteId"?,`
/// `"pos":n|null,"target":"text"|"image"|"none"}` or `"null"` for an
/// out-of-range page
pub fn hit_test_regions_json(
    display_list: &str,
    page_index: usize,
    x: f64,
    y: f64,
) -> Result<String, String> {
    let dl: DisplayList = serde_json::from_str(display_list).map_err(|e| format!("parse: {e}"))?;
    match hit_test_regions(&dl, page_index, x, y) {
        Some(hit) => serde_json::to_string(&hit).map_err(|e| format!("serialize: {e}")),
        None => Ok("null".to_string()),
    }
}

