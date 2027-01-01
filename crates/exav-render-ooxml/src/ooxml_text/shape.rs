// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! OpenType shaping via rustybuzz.
//!
//! One shaping call covers one run of uniform font/size/features. Script is
//! inferred from the text (rustybuzz's segment-property guess); callers that
//! already resolved bidi levels should pass the run direction explicitly via
//! [`shape_with_direction`]. Bidi reordering happens above this layer using
//! [`crate::bidi`] runs, so text handed in here is a single directional run.

use crate::ooxml_text::family_metrics::{FamilyMetrics, family_cluster_advance};
use crate::ooxml_text::font_store::{
    FontError, FontId, FontStore, MAX_CACHED_SHAPE_TEXT_BYTES, ShapeCacheKey, covered_character,
};
use std::collections::BTreeMap;
use std::str::FromStr;

/// One positioned glyph produced by shaping.
///
/// `cluster` is the byte index into the input text of the character (cluster)
/// this glyph belongs to — the glyph↔char mapping the display-list
/// `cluster_map` and hit-testing are built from.
///
/// Advances and offsets are scaled to `size` (same unit the caller passed,
/// e.g. CSS px or twips): `value_font_units * size / units_per_em`.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ShapedGlyph {
    pub glyph_id: u32,
    pub cluster: u32,
    pub x_advance: f32,
    pub x_offset: f32,
    pub y_offset: f32,
}

/// An OpenType feature setting, e.g. `(*b"liga", 0)` to disable ligatures or
/// `(*b"smcp", 1)` for small caps. Applied over the whole run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ShapeFeature {
    pub tag: [u8; 4],
    pub value: u32,
}

impl From<ShapeFeature> for String {
    fn from(feature: ShapeFeature) -> Self {
        let tag = String::from_utf8_lossy(&feature.tag);
        if feature.value == 1 {
            tag.into_owned()
        } else {
            format!("{tag}={}", feature.value)
        }
    }
}

impl TryFrom<String> for ShapeFeature {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let (tag, value) = value.split_once('=').unwrap_or((&value, "1"));
        Ok(Self {
            tag: tag
                .as_bytes()
                .try_into()
                .map_err(|_| "expected four-byte tag")?,
            value: value.parse().map_err(|_| "invalid feature value")?,
        })
    }
}

/// Direction to use when shaping a single bidi-level run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShapeDirection {
    /// Let rustybuzz infer from script, preserving the historical `shape` API.
    #[default]
    Auto,
    Ltr,
    Rtl,
}

/// The logical text on either side of a shaped range.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShapeContext<'a> {
    pub before: &'a str,
    pub after: &'a str,
}

/// Whether `character` is a Unicode nonspacing mark.
pub fn is_nonspacing_mark(character: char) -> bool {
    unicode_bidi::bidi_class(character) == unicode_bidi::BidiClass::NSM
}

/// Shape `text` with the given registered font, returning glyphs in visual
/// order with advances/offsets scaled to `size`.
///
/// Kerning and default OpenType features (GSUB ligatures, GPOS kerning) are
/// applied by rustybuzz; `features` overrides/extends them.
pub fn shape(
    store: &FontStore,
    font: FontId,
    text: &str,
    size: f32,
    features: &[ShapeFeature],
) -> Result<Vec<ShapedGlyph>, FontError> {
    shape_with_direction(store, font, text, size, features, ShapeDirection::Auto)
}

/// Shape `text` with an explicit resolved direction.
///
/// Use this for UBA level runs. It keeps neutral-only or script-mixed slices
/// from depending on rustybuzz's script-based direction guess.
pub fn shape_with_direction(
    store: &FontStore,
    font: FontId,
    text: &str,
    size: f32,
    features: &[ShapeFeature],
    direction: ShapeDirection,
) -> Result<Vec<ShapedGlyph>, FontError> {
    shape_with_properties(store, font, text, size, features, direction, None)
}

/// Shape with explicit direction and an optional BCP-47 language tag.
///
/// Language-sensitive OpenType substitutions (localized forms, for example)
/// must receive the same run language during measurement and display-list
/// shaping. Invalid/empty tags are ignored rather than reaching a font parser.
pub fn shape_with_properties(
    store: &FontStore,
    font: FontId,
    text: &str,
    size: f32,
    features: &[ShapeFeature],
    direction: ShapeDirection,
    language: Option<&str>,
) -> Result<Vec<ShapedGlyph>, FontError> {
    shape_in_context(
        store,
        font,
        text,
        size,
        features,
        direction,
        language,
        ShapeContext::default(),
    )
}

/// Shapes Word's optional features only in Latin, Greek and Cyrillic text.
pub fn shape_with_word_features(
    store: &FontStore,
    font: FontId,
    text: &str,
    size: f32,
    features: &[ShapeFeature],
    direction: ShapeDirection,
    language: Option<&str>,
) -> Result<Vec<ShapedGlyph>, FontError> {
    if features.is_empty() {
        return shape_with_properties(store, font, text, size, features, direction, language);
    }
    let mask = crate::ooxml_text::word_metrics::word_typography_mask(text);
    if mask.iter().all(|enabled| *enabled) {
        return shape_with_properties(store, font, text, size, features, direction, language);
    }
    let unmodified: Vec<_> = features
        .iter()
        .copied()
        .filter(|feature| {
            !matches!(
                &feature.tag,
                b"liga" | b"clig" | b"hlig" | b"dlig" | b"calt"
            )
        })
        .collect();
    if mask.iter().all(|enabled| !*enabled) {
        return shape_with_properties(store, font, text, size, &unmodified, direction, language);
    }
    let mut ranges: Vec<(std::ops::Range<usize>, bool)> = Vec::new();
    for ((byte, ch), enabled) in text.char_indices().zip(mask) {
        if let Some((range, previous)) = ranges.last_mut()
            && *previous == enabled
        {
            range.end = byte + ch.len_utf8();
        } else {
            ranges.push((byte..byte + ch.len_utf8(), enabled));
        }
    }
    if direction == ShapeDirection::Rtl {
        ranges.reverse();
    }
    let mut result = Vec::new();
    for (range, enabled) in ranges {
        let mut glyphs = shape_with_properties(
            store,
            font,
            &text[range.clone()],
            size,
            if enabled { features } else { &unmodified },
            direction,
            language,
        )?;
        for glyph in &mut glyphs {
            glyph.cluster += range.start as u32;
        }
        result.extend(glyphs);
    }
    Ok(result)
}

/// Shape with [`shape_with_properties`], letting joining at the edges see the
/// text around `text`. Context selects joining forms only: it forms no
/// ligature and places no mark across the edge.
#[allow(clippy::too_many_arguments)]
pub fn shape_in_context(
    store: &FontStore,
    font: FontId,
    text: &str,
    size: f32,
    features: &[ShapeFeature],
    direction: ShapeDirection,
    language: Option<&str>,
    context: ShapeContext<'_>,
) -> Result<Vec<ShapedGlyph>, FontError> {
    let cache_key = (text.len() <= MAX_CACHED_SHAPE_TEXT_BYTES).then(|| ShapeCacheKey {
        font,
        text: text.to_owned(),
        size_bits: size.to_bits(),
        features: features
            .iter()
            .map(|feature| (feature.tag, feature.value))
            .collect(),
        direction: match direction {
            ShapeDirection::Auto => 0,
            ShapeDirection::Ltr => 1,
            ShapeDirection::Rtl => 2,
        },
        // Over-long tags are ignored by shaping below, so they are keyed as
        // absent rather than retained verbatim in cache keys.
        language: language
            .filter(|tag| tag.len() <= 128)
            .map(ToOwned::to_owned),
        before: context.before.to_owned(),
        after: context.after.to_owned(),
    });
    if let Some(glyphs) = cache_key.as_ref().and_then(|key| store.cached_shape(key)) {
        return Ok(glyphs);
    }
    let face = store
        .shaping_face(font)?
        .ok_or_else(|| FontError::Parse("rustybuzz rejected font bytes".to_string()))?;

    let no_break_hyphen = if text.contains('\u{2011}') {
        covered_character(store, font, '\u{2011}')?.unwrap_or('\u{2011}')
    } else {
        '\u{2011}'
    };
    let mut buffer = crate::shim::rustybuzz::UnicodeBuffer::new();
    if no_break_hyphen == '\u{2011}' {
        buffer.push_str(text);
    } else {
        for (byte, ch) in text.char_indices() {
            buffer.add(
                if ch == '\u{2011}' {
                    no_break_hyphen
                } else {
                    ch
                },
                byte as u32,
            );
        }
    }
    // Adding text resets the post-context, so this follows it.
    buffer.set_pre_context(context.before);
    buffer.set_post_context(context.after);
    match direction {
        ShapeDirection::Auto => {}
        ShapeDirection::Ltr => buffer.set_direction(crate::shim::rustybuzz::Direction::LeftToRight),
        ShapeDirection::Rtl => buffer.set_direction(crate::shim::rustybuzz::Direction::RightToLeft),
    }
    if let Some(language) = language
        && language.len() <= 128
        && let Ok(language) = crate::shim::rustybuzz::Language::from_str(language)
    {
        buffer.set_language(language);
    }

    let features: Vec<crate::shim::rustybuzz::Feature> = features
        .iter()
        .map(|f| {
            crate::shim::rustybuzz::Feature::new(crate::shim::rustybuzz::ttf_parser::Tag::from_bytes(&f.tag), f.value, ..)
        })
        .collect();

    let glyphs = crate::shim::rustybuzz::shape(face, &features, buffer);

    let upem = store.metrics(font)?.units_per_em as f32;
    let scale = size / upem;
    let horizontal = scale * store.advance_scale(font)?;

    let mut glyphs: Vec<_> = glyphs
        .glyph_infos()
        .iter()
        .zip(glyphs.glyph_positions())
        .map(|(info, pos)| ShapedGlyph {
            glyph_id: info.glyph_id,
            cluster: info.cluster,
            x_advance: pos.x_advance as f32 * horizontal,
            x_offset: pos.x_offset as f32 * horizontal,
            y_offset: pos.y_offset as f32 * scale,
        })
        .collect();
    // rustybuzz 0.20.1 reverses a backward buffer for the legacy `kern` table
    // and then skips the un-reverse when kerning was turned off, so a `kern=0`
    // RTL run can come back in logical order. Visual order is the contract.
    if direction == ShapeDirection::Rtl
        && let (Some(first), Some(last)) = (glyphs.first(), glyphs.last())
        && first.cluster < last.cluster
    {
        glyphs.reverse();
    }
    if let Some(widths) = store.family_widths(font)? {
        apply_family_widths(&mut glyphs, text, size, widths, no_break_hyphen);
    }
    if let Some(cache_key) = cache_key {
        store.cache_shape(cache_key, &glyphs);
    }
    Ok(glyphs)
}

fn apply_family_widths(
    glyphs: &mut [ShapedGlyph],
    text: &str,
    size: f32,
    widths: &FamilyMetrics,
    no_break_hyphen: char,
) {
    let mut clusters: BTreeMap<u32, (bool, Option<f32>)> = BTreeMap::new();
    for glyph in glyphs.iter() {
        let (has_advance, _) = clusters.entry(glyph.cluster).or_insert((false, None));
        *has_advance |= glyph.x_advance != 0.0;
    }
    let offsets: Vec<_> = clusters
        .keys()
        .map(|&offset| offset as usize)
        .chain(std::iter::once(text.len()))
        .collect();
    for bounds in offsets.windows(2) {
        if !clusters[&(bounds[0] as u32)].0 {
            continue;
        }
        let advance = text
            .get(bounds[0]..bounds[1])
            .and_then(|cluster| {
                if no_break_hyphen != '\u{2011}' && cluster.contains('\u{2011}') {
                    let substituted: String = cluster
                        .chars()
                        .map(|ch| {
                            if ch == '\u{2011}' {
                                no_break_hyphen
                            } else {
                                ch
                            }
                        })
                        .collect();
                    family_cluster_advance(widths, &substituted)
                } else {
                    family_cluster_advance(widths, cluster)
                }
            })
            .map(|advance| (advance * 1000.0).round());
        clusters.insert(
            bounds[0] as u32,
            (true, advance.map(|advance| advance * (size / 1000.0))),
        );
    }
    for glyph in glyphs {
        if let Some((_, Some(advance))) = clusters.get_mut(&glyph.cluster) {
            glyph.x_advance = *advance;
            *advance = 0.0;
        }
    }
}

pub(crate) fn is_default_ignorable(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x034F
            | 0x061C
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFF8
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

