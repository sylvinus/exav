// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;

use exav_render_ooxml::ooxml_text::shape::{shape_with_properties, shape_with_word_features};
use exav_render_ooxml::ooxml_text::{FontId, FontStore, ShapeDirection, ShapeFeature, ShapedGlyph};
use serde_json::Number;

use crate::docx_layout::display_list::{
    GlyphRunPrimitive, LeaderGlyphMetadata, TextRunPrimitive, docx_paint_features,
};

/// Layout font chains keyed as `"<family lowercase>|<bold>|<italic>"`.
pub type FontChains = HashMap<String, Vec<FontId>>;

#[derive(Clone)]
struct FontSpec {
    family: String,
    size: f32,
    bold: bool,
    italic: bool,
    small_caps: bool,
}

/// A parsed shorthand and its font-chain key.
pub struct ParsedFont {
    spec: FontSpec,
    chain_key: String,
}

const MAX_CACHED_FONT_SPECS: usize = 256;
const MAX_FONT_SPEC_KEY_BYTES: usize = 65_536;

/// Parsed font shorthands keyed by the raw display-list string.
#[derive(Default)]
pub struct FontSpecCache {
    entries: HashMap<Box<str>, Rc<ParsedFont>>,
    key_bytes: usize,
}

impl FontSpecCache {
    pub fn font(&mut self, font: &str) -> Result<Rc<ParsedFont>, String> {
        if let Some(parsed) = self.entries.get(font) {
            return Ok(parsed.clone());
        }
        let spec = parse_font(font)?;
        let parsed = Rc::new(ParsedFont {
            chain_key: chain_key(&spec),
            spec,
        });
        self.remember(font, &parsed);
        Ok(parsed)
    }

    fn remember(&mut self, font: &str, parsed: &Rc<ParsedFont>) {
        if self.entries.len() >= MAX_CACHED_FONT_SPECS
            || self.key_bytes + font.len() > MAX_FONT_SPEC_KEY_BYTES
        {
            return;
        }
        self.key_bytes += font.len();
        self.entries.insert(font.into(), parsed.clone());
    }
}

fn backstop_chain(spec: &FontSpec, key: &str) -> Result<[FontId; 1], String> {
    if spec
        .family
        .eq_ignore_ascii_case(exav_render_ooxml::ooxml_text::BASE_LATIN_FAMILY)
    {
        Ok([FontId::base_latin(spec.bold, spec.italic)])
    } else {
        Err(format!("missing font chain for `{key}`"))
    }
}

fn chain_key(spec: &FontSpec) -> String {
    format!(
        "{}|{}|{}",
        spec.family.to_lowercase(),
        u8::from(spec.bold),
        u8::from(spec.italic)
    )
}

struct FontSegment {
    start: usize,
    end: usize,
    font: FontId,
}

fn painted_chars(run: &TextRunPrimitive) -> u64 {
    if run.all_caps {
        run.text
            .chars()
            .map(|character| character.to_uppercase().count() as u64)
            .sum()
    } else {
        run.text.chars().count() as u64
    }
}

fn active_leader(leader: Option<&LeaderGlyphMetadata>) -> Option<&LeaderGlyphMetadata> {
    leader.filter(|leader| {
        leader
            .glyph
            .as_deref()
            .is_some_and(|glyph| !glyph.is_empty())
            && leader.count.unwrap_or(0) > 0
    })
}

fn synthetic_bold(fonts: &FontStore, font: FontId, bold: bool) -> bool {
    bold && !fonts.face_is_bold(font).unwrap_or(false)
}

fn font_segments(
    fonts: &FontStore,
    chain: &[FontId],
    text: &str,
    bold: bool,
    italic: bool,
    family: &str,
) -> Result<Vec<FontSegment>, String> {
    let mut segments: Vec<FontSegment> = Vec::new();
    for (start, character) in text.char_indices() {
        let end = start + character.len_utf8();
        let font = fonts
            .resolve_with_family(chain, character, bold, italic, family)
            .ok_or_else(|| "font chain is empty".to_string())?;
        if let Some(last) = segments.last_mut()
            && last.font == font
        {
            last.end = end;
        } else {
            segments.push(FontSegment { start, end, font });
        }
    }
    Ok(segments)
}

fn parse_font(font: &str) -> Result<FontSpec, String> {
    let mut size_match = None;
    let mut cursor = 0usize;
    for token in font.split_whitespace() {
        let relative = font[cursor..]
            .find(token)
            .ok_or_else(|| format!("unsupported CSS font shorthand: {font}"))?;
        let index = cursor + relative;
        cursor = index + token.len();
        if token.strip_suffix("px").is_some() {
            size_match = Some((index, token));
            break;
        }
    }
    let (size_index, size_token) =
        size_match.ok_or_else(|| format!("unsupported CSS font shorthand: {font}"))?;
    let size = size_token
        .strip_suffix("px")
        .and_then(|value| value.parse::<f32>().ok())
        .filter(|value| value.is_finite() && *value > 0.0)
        .ok_or_else(|| format!("unsupported CSS font size: {size_token}"))?;
    let mut bold = false;
    let mut italic = false;
    let mut small_caps = false;
    for token in font[..size_index].split_whitespace() {
        match token {
            "normal" => {}
            "italic" | "oblique" => italic = true,
            "small-caps" => small_caps = true,
            "bold" | "bolder" => bold = true,
            value => {
                let weight = value
                    .parse::<u16>()
                    .map_err(|_| format!("unsupported CSS font token: {value}"))?;
                if !(1..=1000).contains(&weight) {
                    return Err(format!("unsupported CSS font weight: {value}"));
                }
                bold = weight >= 600;
            }
        }
    }
    let family_start = size_index + size_token.len();
    let family_list = font[family_start..].trim();
    let family = crate::docx_layout::measure_blocks::css_primary_family(family_list).to_string();
    if family.is_empty() {
        return Err(format!("CSS font shorthand has no family: {font}"));
    }
    Ok(FontSpec {
        family,
        size,
        bold,
        italic,
        small_caps,
    })
}

impl ParsedFont {
    pub fn size(&self) -> f32 {
        self.spec.size
    }
}

pub enum PlacementEvent<'a> {
    Charge(u64),
    /// Validate an override before shaping the stamp.
    LeaderFill(&'a str),
    Segment(PlacementSegment<'a>),
    Glyph(PlacementGlyph),
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PlacementSegment<'a> {
    pub font: FontId,
    pub size: f32,
    pub synthetic_bold: bool,
    pub skew: bool,
    pub fill: &'a str,
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlacementGlyph {
    pub id: u32,
    pub x: f32,
    pub y: f32,
    pub advance: f32,
    /// UTF-8 bytes in the original run.
    pub source: Option<Range<usize>>,
}

pub struct PreparedText<'a> {
    run: &'a TextRunPrimitive,
    font: &'a ParsedFont,
    kind: TextKind<'a>,
}

enum TextKind<'a> {
    Empty,
    Leader(&'a LeaderGlyphMetadata),
    Shape(TextShape<'a>),
}

struct TextShape<'a> {
    upper: Option<CaseSegment>,
    x: f32,
    baseline: f32,
    letter_spacing: f32,
    word_spacing: f32,
    rtl: bool,
    language: Option<&'a str>,
    features: Vec<ShapeFeature>,
}

impl<'a> PreparedText<'a> {
    /// Charges ordinary text once before any paint passes.
    pub fn new(
        run: &'a TextRunPrimitive,
        font: &'a ParsedFont,
        mut emit: impl FnMut(PlacementEvent<'_>) -> Result<(), String>,
    ) -> Result<Self, String> {
        let kind = if run.text.is_empty() {
            TextKind::Empty
        } else if let Some(leader) = active_leader(run.attrs.leader_glyphs.as_deref()) {
            TextKind::Leader(leader)
        } else {
            emit(PlacementEvent::Charge(painted_chars(run)))?;
            let upper = run.all_caps.then(|| {
                let mut segment = CaseSegment::default();
                for (start, ch) in run.text.char_indices() {
                    segment.push(start..start + ch.len_utf8(), ch.to_uppercase());
                }
                segment
            });
            let letter_spacing = run
                .letter_spacing
                .as_ref()
                .map(number_f32)
                .transpose()?
                .unwrap_or(0.0);
            let word_spacing = run
                .word_spacing
                .as_ref()
                .map(number_f32)
                .transpose()?
                .unwrap_or(0.0);
            let x = number_f32(&run.x)?;
            let baseline = number_f32(&run.baseline_y)?;
            let features =
                docx_paint_features(run.attrs.font_features.as_deref().map(Vec::as_slice));
            TextKind::Shape(TextShape {
                upper,
                x,
                baseline,
                letter_spacing,
                word_spacing,
                rtl: run.rtl == Some(true),
                language: run.attrs.lang.as_deref(),
                features,
            })
        };
        Ok(Self { run, font, kind })
    }

    pub fn is_leader(&self) -> bool {
        matches!(self.kind, TextKind::Leader(_))
    }
}

/// Streams a single pass in paint order.
pub fn place_text(
    run: &PreparedText<'_>,
    fonts: &FontStore,
    chains: &FontChains,
    emit: impl FnMut(PlacementEvent<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let mut placement = Placement {
        fonts,
        chains,
        emit,
    };
    match &run.kind {
        TextKind::Empty => Ok(()),
        TextKind::Leader(leader) => placement.place_leader(run.run, leader, run.font),
        TextKind::Shape(shape) => placement.place_cased_text(run, shape).map(|_| ()),
    }
}

pub struct PreparedGlyphRun<'a> {
    run: &'a GlyphRunPrimitive,
}

impl<'a> PreparedGlyphRun<'a> {
    pub fn new(
        run: &'a GlyphRunPrimitive,
        mut emit: impl FnMut(PlacementEvent<'_>) -> Result<(), String>,
    ) -> Result<Option<Self>, String> {
        emit(PlacementEvent::Charge(run.glyphs.len() as u64))?;
        if run.glyphs.is_empty() {
            return Ok(None);
        }
        if !run.size.is_finite() || run.size <= 0.0 || run.size > f32::MAX as f64 {
            return Err("glyph run size must be finite and positive".to_string());
        }
        Ok(Some(Self { run }))
    }
}

pub fn place_glyph_run(
    run: &PreparedGlyphRun<'_>,
    mut emit: impl FnMut(PlacementEvent<'_>) -> Result<(), String>,
) -> Result<(), String> {
    let run = run.run;
    let bounds = cluster_bounds(&run.text, run.glyphs.iter().map(|glyph| glyph.cluster));
    emit(PlacementEvent::Segment(PlacementSegment {
        font: FontId::from_u32(run.font_id),
        size: run.size as f32,
        synthetic_bold: run.synthetic_bold,
        skew: false,
        fill: &run.color,
    }))?;
    for glyph in &run.glyphs {
        emit(PlacementEvent::Glyph(PlacementGlyph {
            id: glyph.id,
            x: glyph.x as f32,
            y: glyph.y as f32,
            advance: glyph.advance as f32,
            source: cluster_range(&bounds, glyph.cluster),
        }))?;
    }
    Ok(())
}

fn number_f32(number: &Number) -> Result<f32, String> {
    let value = number
        .as_f64()
        .ok_or_else(|| "display-list number is not finite".to_string())? as f32;
    value
        .is_finite()
        .then_some(value)
        .ok_or_else(|| "display-list number is outside the raster coordinate range".to_string())
}

#[derive(Default)]
struct CaseSegment {
    text: String,
    source: Vec<(usize, Range<usize>)>,
    small: bool,
    expanded: bool,
}

impl CaseSegment {
    fn push(&mut self, source: Range<usize>, chars: impl IntoIterator<Item = char>) {
        for ch in chars {
            self.source.push((self.text.len(), source.clone()));
            self.text.push(ch);
        }
    }
}

fn cased_source(source: &[(usize, Range<usize>)], range: Range<usize>) -> Range<usize> {
    let first = source.partition_point(|(offset, _)| *offset <= range.start) - 1;
    let last = source.partition_point(|(offset, _)| *offset < range.end) - 1;
    source[first].1.start..source[last].1.end
}

fn cluster_bounds(text: &str, clusters: impl Iterator<Item = u32>) -> Vec<usize> {
    let mut bounds: Vec<_> = clusters
        .map(|cluster| cluster as usize)
        .filter(|&start| start < text.len() && text.is_char_boundary(start))
        .collect();
    bounds.sort_unstable();
    bounds.dedup();
    bounds.push(text.len());
    bounds
}

fn cluster_range(bounds: &[usize], cluster: u32) -> Option<Range<usize>> {
    let start = cluster as usize;
    let index = bounds.binary_search(&start).ok()?;
    Some(start..*bounds.get(index + 1)?)
}

fn direction(rtl: bool) -> ShapeDirection {
    if rtl {
        ShapeDirection::Rtl
    } else {
        ShapeDirection::Ltr
    }
}

struct Placement<'a, E> {
    fonts: &'a FontStore,
    chains: &'a FontChains,
    emit: E,
}

impl<E> Placement<'_, E>
where
    E: FnMut(PlacementEvent<'_>) -> Result<(), String>,
{
    fn place_cased_text(
        &mut self,
        prepared: &PreparedText<'_>,
        shape: &TextShape<'_>,
    ) -> Result<f32, String> {
        let run = prepared.run;
        let font = prepared.font;
        let spec = &font.spec;
        let small_caps = (run.small_caps || spec.small_caps) && !run.all_caps;
        if !small_caps {
            let (text, source) = match &shape.upper {
                Some(upper) => (upper.text.as_str(), Some(upper.source.as_slice())),
                None => (run.text.as_str(), None),
            };
            return self.place_resolved_text(
                text,
                source,
                shape.x,
                spec,
                &font.chain_key,
                shape,
                shape.letter_spacing,
                &run.color,
            );
        }

        let mut segments: Vec<CaseSegment> = Vec::new();
        for (start, ch) in run.text.char_indices() {
            let source = start..start + ch.len_utf8();
            if !ch.is_lowercase() {
                if segments.last().is_none_or(|segment| segment.small) {
                    segments.push(CaseSegment::default());
                }
                segments.last_mut().unwrap().push(source, [ch]);
                continue;
            }
            let upper = exav_render_ooxml::ooxml_text::uppercase_for_language(ch, shape.language);
            let expanded = upper.len() > 1;
            if expanded
                || segments
                    .last()
                    .is_none_or(|segment| !segment.small || segment.expanded)
            {
                segments.push(CaseSegment {
                    small: true,
                    expanded,
                    ..CaseSegment::default()
                });
            }
            segments.last_mut().unwrap().push(source, upper);
        }
        if shape.rtl {
            segments.reverse();
        }
        let small_spec = FontSpec {
            size: spec.size * exav_render_ooxml::ooxml_text::BROWSER_SMALL_CAPS_ADVANCE_SCALE,
            ..spec.clone()
        };
        let mut pen = shape.x;
        let count = segments.len();
        for (index, segment) in segments.into_iter().enumerate() {
            let spacing = if segment.expanded {
                0.0
            } else {
                shape.letter_spacing
            };
            pen += self.place_resolved_text(
                &segment.text,
                Some(&segment.source),
                pen,
                if segment.small { &small_spec } else { spec },
                &font.chain_key,
                shape,
                spacing,
                &run.color,
            )?;
            if index + 1 < count {
                pen += shape.letter_spacing;
            }
        }
        Ok(pen - shape.x)
    }

    #[allow(clippy::too_many_arguments)]
    fn place_resolved_text(
        &mut self,
        text: &str,
        source: Option<&[(usize, Range<usize>)]>,
        x: f32,
        spec: &FontSpec,
        key: &str,
        shape: &TextShape<'_>,
        letter_spacing: f32,
        fill: &str,
    ) -> Result<f32, String> {
        let segments = self.resolve_segments(text, spec, key)?;
        let mut pen = x;
        let direction = direction(shape.rtl);
        for index in 0..segments.len() {
            let segment_index = if shape.rtl {
                segments.len() - 1 - index
            } else {
                index
            };
            let segment = &segments[segment_index];
            let segment_text = &text[segment.start..segment.end];
            let synthetic_bold = synthetic_bold(self.fonts, segment.font, spec.bold);
            let glyphs = shape_with_word_features(
                self.fonts,
                segment.font,
                segment_text,
                spec.size,
                &shape.features,
                direction,
                shape.language,
            )
            .map_err(|error| error.to_string())?;
            let charged = segment_text.chars().count() as u64;
            (self.emit)(PlacementEvent::Charge(
                (glyphs.len() as u64).saturating_sub(charged),
            ))?;
            (self.emit)(PlacementEvent::Segment(PlacementSegment {
                font: segment.font,
                size: spec.size,
                synthetic_bold,
                skew: false,
                fill,
            }))?;
            let bounds = cluster_bounds(segment_text, glyphs.iter().map(|glyph| glyph.cluster));
            for (glyph_index, glyph) in glyphs.iter().enumerate() {
                let glyph_source = cluster_range(&bounds, glyph.cluster).map(|range| {
                    let range = segment.start + range.start..segment.start + range.end;
                    match source {
                        Some(source) => cased_source(source, range),
                        None => range,
                    }
                });
                self.emit_glyph(glyph, pen, shape.baseline, glyph_source)?;
                pen += glyph.x_advance;
                let cluster_ends = glyphs
                    .get(glyph_index + 1)
                    .is_none_or(|next| next.cluster != glyph.cluster);
                if cluster_ends {
                    let source = segment_text
                        .get(glyph.cluster as usize..)
                        .and_then(|tail| tail.chars().next());
                    if source == Some(' ') {
                        pen += shape.word_spacing;
                    }
                    let has_more = glyph_index + 1 < glyphs.len()
                        || if shape.rtl {
                            segment_index > 0
                        } else {
                            segment_index + 1 < segments.len()
                        };
                    if has_more {
                        pen += letter_spacing;
                    }
                }
            }
        }
        Ok(pen - x)
    }

    fn emit_glyph(
        &mut self,
        glyph: &ShapedGlyph,
        pen: f32,
        baseline: f32,
        source: Option<Range<usize>>,
    ) -> Result<(), String> {
        (self.emit)(PlacementEvent::Glyph(PlacementGlyph {
            id: glyph.glyph_id,
            x: pen + glyph.x_offset,
            y: baseline - glyph.y_offset,
            advance: glyph.x_advance,
            source,
        }))
    }

    fn resolve_segments(
        &self,
        text: &str,
        spec: &FontSpec,
        key: &str,
    ) -> Result<Vec<FontSegment>, String> {
        let backstop;
        let chain: &[FontId] = match self.chains.get(key) {
            Some(chain) => chain.as_slice(),
            None => {
                backstop = backstop_chain(spec, key)?;
                &backstop
            }
        };
        if chain.is_empty() {
            return Err(format!("font chain `{key}` is empty"));
        }
        font_segments(
            self.fonts,
            chain,
            text,
            spec.bold,
            spec.italic,
            &spec.family,
        )
    }
}

struct ShapedSegment {
    segment: FontSegment,
    glyphs: Vec<ShapedGlyph>,
    bounds: Vec<usize>,
}

impl<E> Placement<'_, E>
where
    E: FnMut(PlacementEvent<'_>) -> Result<(), String>,
{
    fn place_leader(
        &mut self,
        run: &TextRunPrimitive,
        leader: &LeaderGlyphMetadata,
        run_font: &ParsedFont,
    ) -> Result<(), String> {
        let count = usize::try_from(leader.count.unwrap_or(0))
            .map_err(|_| "leader glyph count is too large".to_string())?;
        let glyph = leader
            .glyph
            .as_deref()
            .ok_or_else(|| "leader glyph is missing".to_string())?;
        (self.emit)(PlacementEvent::Charge(
            (count as u64).saturating_mul(glyph.chars().count() as u64),
        ))?;
        let advance = leader
            .advance
            .as_ref()
            .map(number_f32)
            .transpose()?
            .unwrap_or(0.0);
        if advance <= 0.0 {
            return Ok(());
        }
        let x = leader
            .x
            .as_ref()
            .map(number_f32)
            .transpose()?
            .unwrap_or(number_f32(&run.x)?);
        let baseline = leader
            .baseline_y
            .as_ref()
            .map(number_f32)
            .transpose()?
            .unwrap_or(number_f32(&run.baseline_y)?);
        let mut spec = run_font.spec.clone();
        if let Some(font) = leader.font.as_deref() {
            match parse_font(font) {
                Ok(parsed) => {
                    spec.family = parsed.family;
                    spec.bold = parsed.bold;
                    spec.italic = parsed.italic;
                }
                Err(_) => spec.family = font.to_string(),
            }
        }
        if let Some(size) = &leader.size {
            spec.size = number_f32(size)?;
            if spec.size <= 0.0 {
                return Err("leader glyph size must be positive".to_string());
            }
        }
        let key = match leader.font.as_deref() {
            Some(_) => chain_key(&spec),
            None => run_font.chain_key.clone(),
        };
        let fill = match leader.color.as_deref() {
            Some(fill) => {
                (self.emit)(PlacementEvent::LeaderFill(fill))?;
                fill
            }
            None => &run.color,
        };
        let rtl = leader.rtl == Some(true);
        let stamp = self.shape_stamp(glyph, &spec, &key, direction(rtl), count, leader.font_id)?;
        let source = LeaderSource::new(run, glyph);
        for index in 0..count {
            let visual_index = if rtl { count - 1 - index } else { index };
            let origin = x + visual_index as f32 * advance;
            let source_offset = source.offset(&run.text, index);
            let mut pen = origin;
            for shaped in &stamp {
                let segment = &shaped.segment;
                let synthetic_bold = synthetic_bold(self.fonts, segment.font, spec.bold);
                (self.emit)(PlacementEvent::Segment(PlacementSegment {
                    font: segment.font,
                    size: spec.size,
                    synthetic_bold,
                    skew: false,
                    fill,
                }))?;
                for glyph in &shaped.glyphs {
                    let glyph_source = source_offset.and_then(|offset| {
                        cluster_range(&shaped.bounds, glyph.cluster).map(|range| {
                            let range = segment.start + range.start..segment.start + range.end;
                            let range = match &source.replacement {
                                Some(replacement) => cased_source(replacement, range),
                                None => range,
                            };
                            offset + range.start..offset + range.end
                        })
                    });
                    self.emit_glyph(glyph, pen, baseline, glyph_source)?;
                    pen += glyph.x_advance;
                }
            }
        }
        Ok(())
    }

    fn shape_stamp(
        &mut self,
        text: &str,
        spec: &FontSpec,
        key: &str,
        direction: ShapeDirection,
        count: usize,
        font_id: Option<u32>,
    ) -> Result<Vec<ShapedSegment>, String> {
        let segments = if let Some(raw) = font_id {
            vec![FontSegment {
                start: 0,
                end: text.len(),
                font: FontId::from_u32(raw),
            }]
        } else {
            self.resolve_segments(text, spec, key)?
        };
        let mut stamp = Vec::new();
        let mut excess = 0u64;
        for segment in segments {
            let segment_text = &text[segment.start..segment.end];
            let glyphs = shape_with_properties(
                self.fonts,
                segment.font,
                segment_text,
                spec.size,
                &[],
                direction,
                None,
            )
            .map_err(|error| error.to_string())?;
            excess = excess.saturating_add(
                (glyphs.len() as u64).saturating_sub(segment_text.chars().count() as u64),
            );
            stamp.push(ShapedSegment {
                segment,
                glyphs,
                bounds: Vec::new(),
            });
        }
        if direction == ShapeDirection::Rtl {
            stamp.reverse();
        }
        (self.emit)(PlacementEvent::Charge(excess.saturating_mul(count as u64)))?;
        for shaped in &mut stamp {
            let text = &text[shaped.segment.start..shaped.segment.end];
            shaped.bounds = cluster_bounds(text, shaped.glyphs.iter().map(|glyph| glyph.cluster));
        }
        Ok(stamp)
    }
}

struct LeaderSource<'a> {
    stamp: &'a str,
    replacement: Option<Vec<(usize, Range<usize>)>>,
}

impl<'a> LeaderSource<'a> {
    fn new(run: &'a TextRunPrimitive, glyph: &'a str) -> Self {
        if run.text.starts_with(glyph) {
            return Self {
                stamp: glyph,
                replacement: None,
            };
        }
        if run
            .paint_text
            .as_deref()
            .is_some_and(|text| text.starts_with(glyph))
        {
            let mut mapping = Vec::new();
            for ((offset, _), (start, ch)) in glyph.char_indices().zip(run.text.char_indices()) {
                mapping.push((offset, start..start + ch.len_utf8()));
            }
            if mapping.len() == glyph.chars().count() {
                let end = mapping.last().map_or(0, |(_, range)| range.end);
                return Self {
                    stamp: &run.text[..end],
                    replacement: Some(mapping),
                };
            }
        }
        Self {
            stamp: glyph,
            replacement: None,
        }
    }

    fn offset(&self, text: &str, logical_index: usize) -> Option<usize> {
        let offset = logical_index.checked_mul(self.stamp.len())?;
        text.get(offset..)?
            .starts_with(self.stamp)
            .then_some(offset)
    }
}

