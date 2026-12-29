// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Typed bridge between layout blocks and `ooxml-text` measurement.
//!
//! Field-for-field equivalent of the JSON envelope this used to serialize:
//! every mapping here mirrors what serde did at that boundary, including its
//! strictness — a value the JSON parse would have rejected makes
//! [`measure_paragraph`] return `None` so the caller falls back to the
//! synthetic extent, exactly as an `"invalid: "` error used to.

use exav_office_base::ooxml_text::measure::{
    AttrsIn, BlockIn, CompatIn, DefaultsIn, FloatSegmentIn, FloatZoneIn, FontChains, IndentIn,
    InlineListMarker, MeasureRequest, RotationBoundsIn, RunFontSlotsIn, RunIn, RunLanguageSlotsIn,
    SpacingIn, TabStopIn,
};
use serde::Deserialize;
use serde_json::Value;

use crate::docx_layout::measure_blocks::{FloatingZone, MeasurementConfig, ParagraphMeasureContext};
use crate::docx_layout::types::{
    ImageRun, ParagraphAttrs, ParagraphBlock, Run, RunFormatting, TabStop, TypesetBidiSlice,
    TypesetClusterAdvance, TypesetRow, TypesetRowSegment, TypesetRunAdvance,
};

/// Measure one paragraph through the typed path; `None` mirrors the old
/// fallbacks (unparseable envelope, `UNSUPPORTED`, or a measurement error).
pub(crate) fn measure_paragraph(
    paragraph: &ParagraphBlock,
    content_width: f64,
    config: &MeasurementConfig,
    context: ParagraphMeasureContext<'_>,
) -> Option<crate::docx_layout::types::ParagraphExtent> {
    let block = block_in(paragraph, content_width)?;
    let defaults = defaults_in(&config.defaults)?;
    let compat = compat_in(&config.compat, &block)?;
    let zones = match context.floating_zones {
        None => None,
        Some(zones) => Some(
            zones
                .iter()
                .map(zone_in)
                .collect::<Option<Vec<FloatZoneIn>>>()?,
        ),
    };
    let request = MeasureRequest {
        block: &block,
        max_width: content_width as f32,
        font_chains: FontChains::BTree(&config.font_chains),
        defaults: &defaults,
        compat,
        floating_zones: zones.as_deref(),
        paragraph_y_offset: context
            .floating_zones
            .is_some()
            .then_some(context.cumulative_y)
            .and_then(finite),
        authoritative_shaping: config.authoritative_shaping,
        in_table_cell: context.in_table_cell,
    };
    let extent = crate::docx_layout::measure_paragraph_typed_resident(&request).ok()?;
    let mut extent = extent_from_out(extent);
    crate::docx_layout::leading_inline_box::restore_extent(paragraph, &mut extent);
    Some(extent)
}

pub(crate) fn intrinsic_widths(
    paragraph: &ParagraphBlock,
    content_width: f64,
    config: &MeasurementConfig,
) -> Option<(f64, f64)> {
    if paragraph.runs.iter().any(|run| {
        let fmt = match run {
            Run::Text(text) => &text.fmt,
            Run::Tab(tab) => &tab.fmt,
            Run::Field(field) => &field.fmt,
            _ => return false,
        };
        fmt.letter_spacing.is_some_and(|spacing| spacing < 0.0)
            || fmt.horizontal_scale.is_some_and(|scale| scale < 100.0)
    }) {
        return None;
    }
    let block = block_in(paragraph, content_width)?;
    let defaults = defaults_in(&config.defaults)?;
    let request = MeasureRequest {
        block: &block,
        max_width: content_width as f32,
        font_chains: FontChains::BTree(&config.font_chains),
        defaults: &defaults,
        compat: compat_in(&config.compat, &block)?,
        floating_zones: None,
        paragraph_y_offset: None,
        authoritative_shaping: config.authoritative_shaping,
        in_table_cell: false,
    };
    crate::docx_layout::with_measure_fonts(|store| {
        exav_office_base::ooxml_text::measure::measure_intrinsic_widths(&store.borrow(), &request)
            .ok()
            .map(|(minimum, maximum)| (f64::from(minimum), f64::from(maximum)))
    })
}

/// The paragraph's narrowest width without a line breaking inside a word,
/// per [`ooxml_text::min_content_width_typed`]; `None` when the typed path
/// cannot measure it.
pub(crate) fn min_content_width(
    paragraph: &ParagraphBlock,
    content_width: f64,
    config: &MeasurementConfig,
) -> Option<f64> {
    let block = block_in(paragraph, content_width)?;
    let defaults = defaults_in(&config.defaults)?;
    let request = MeasureRequest {
        block: &block,
        max_width: content_width as f32,
        font_chains: FontChains::BTree(&config.font_chains),
        defaults: &defaults,
        compat: compat_in(&config.compat, &block)?,
        floating_zones: None,
        paragraph_y_offset: None,
        authoritative_shaping: config.authoritative_shaping,
        in_table_cell: false,
    };
    crate::docx_layout::min_content_width_typed_resident(&request)
        .ok()
        .map(f64::from)
}

fn block_in(paragraph: &ParagraphBlock, content_width: f64) -> Option<BlockIn> {
    let measured = crate::docx_layout::leading_inline_box::measurement_paragraph(paragraph);
    let paragraph = measured.as_ref();
    let attrs = paragraph.attrs.as_ref();
    let indent = attrs.and_then(|attrs| attrs.indent.as_ref());
    let rule_width = (content_width
        - indent.and_then(|indent| indent.left).unwrap_or(0.0)
        - indent.and_then(|indent| indent.right).unwrap_or(0.0))
    .max(0.0);
    Some(BlockIn {
        kind: "paragraph".to_owned(),
        runs: paragraph
            .runs
            .iter()
            .map(|run| {
                let mut mapped = run_in(run)?;
                if let Some(rule) = attrs.and_then(|attrs| {
                    attrs
                        .horizontal_rules
                        .iter()
                        .find(|rule| run.pm_start() == Some(rule.pm_start))
                }) {
                    mapped.kind = "horizontalRule".to_owned();
                    mapped.fallback = Some("\u{200b}".to_owned());
                    mapped.width = finite(rule.advance_width(rule_width));
                }
                Some(mapped)
            })
            .collect::<Option<Vec<_>>>()?,
        attrs: match paragraph.attrs.as_ref() {
            None => None,
            Some(attrs) => Some(attrs_in(attrs)?),
        },
    })
}

/// A non-finite float serialized as `null`, which the JSON boundary read back
/// as absent; the typed path drops it the same way.
fn finite(value: f64) -> Option<f32> {
    value.is_finite().then_some(value as f32)
}

pub(crate) fn defaults_in(defaults: &Value) -> Option<DefaultsIn> {
    DefaultsIn::deserialize(defaults).ok()
}

fn compat_in(compat: &Value, block: &BlockIn) -> Option<CompatIn> {
    let mut parsed = if compat.is_null() {
        CompatIn::default()
    } else {
        CompatIn::deserialize(compat).ok()?
    };
    parsed.space_shrink_limit = Some(crate::docx_layout::docx_space_shrink_limit(compat, block));
    Some(parsed)
}

fn zone_in(zone: &FloatingZone) -> Option<FloatZoneIn> {
    Some(FloatZoneIn {
        left_margin: finite(zone.left_margin)?,
        right_margin: finite(zone.right_margin)?,
        top_y: finite(zone.top_y)?,
        bottom_y: finite(zone.bottom_y)?,
        segments: match zone.segments.as_slice() {
            [] => None,
            strips => Some(
                strips
                    .iter()
                    .map(|strip| {
                        Some(FloatSegmentIn {
                            left_offset: finite(strip.left_offset)?,
                            available_width: finite(strip.available_width)?,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
        },
        full_width_block: zone.full_width_block,
    })
}

pub(crate) fn attrs_in(attrs: &ParagraphAttrs) -> Option<AttrsIn> {
    Some(AttrsIn {
        justification_mode: attrs.justification_mode.clone(),
        alignment: attrs.alignment.clone(),
        spacing: attrs.spacing.as_ref().map(|spacing| SpacingIn {
            before: spacing.before.and_then(finite),
            after: spacing.after.and_then(finite),
            line: spacing.line.and_then(finite),
            line_unit: spacing.line_unit.clone(),
            line_rule: spacing.line_rule.clone(),
        }),
        indent: attrs.indent.as_ref().map(|indent| IndentIn {
            left: indent.left.and_then(finite),
            right: indent.right.and_then(finite),
            first_line: indent.first_line.and_then(finite),
            hanging: indent.hanging.and_then(finite),
        }),
        tabs: match attrs.tabs.as_ref() {
            None => None,
            Some(stops) => Some(stops.iter().map(tab_stop_in).collect::<Option<Vec<_>>>()?),
        },
        bidi: attrs.bidi.unwrap_or(false),
        default_font_size: attrs.default_font_size.and_then(finite),
        default_font_family: attrs.default_font_family.clone(),
        suppress_empty_paragraph_height: attrs.suppress_empty_paragraph_height.unwrap_or(false),
        list_marker: attrs.list_marker.clone(),
        list_marker_hidden: attrs.list_marker_hidden.unwrap_or(false),
        list_marker_font_family: attrs.list_marker_font_family.clone(),
        list_marker_font_size: attrs.list_marker_font_size.and_then(finite),
        list_marker_bold: attrs.list_marker_bold.unwrap_or(false),
        list_marker_italic: attrs.list_marker_italic.unwrap_or(false),
        list_marker_suffix: attrs.list_marker_suffix.clone(),
        default_tab_stop_twips: attrs.default_tab_stop_twips.and_then(finite),
        doc_grid_pitch_px: attrs.doc_grid_pitch_px.and_then(finite),
        snap_to_grid: attrs.snap_to_grid,
        auto_space_de: attrs.auto_space_de,
        auto_space_dn: attrs.auto_space_dn,
    })
}

fn tab_stop_in(stop: &TabStop) -> Option<TabStopIn> {
    Some(TabStopIn {
        val: stop.val.clone(),
        pos: finite(stop.pos)?,
    })
}

fn run_in(run: &Run) -> Option<RunIn> {
    match run {
        Run::Text(text) => {
            let mut out = formatted_run("text", &text.fmt);
            out.text = Some(text.text.clone());
            Some(out)
        }
        Run::Tab(tab) => Some(formatted_run("tab", &tab.fmt)),
        Run::LineBreak(_) => Some(bare_run("lineBreak")),
        Run::Field(field) => {
            let mut out = formatted_run("field", &field.fmt);
            out.fallback = field.fallback.clone();
            // The mark of a comment or of an index entry shows nothing, and takes no room.
            if field.field_type == "OTHER" && field.fallback.as_deref().is_none_or(str::is_empty) {
                out.fallback = Some("\u{200b}".to_owned());
            }
            Some(out)
        }
        Run::Image(image) => image_run(image),
        Run::Reserved(reserved) => {
            let mut out = bare_run("image");
            out.width = finite(reserved.width);
            out.height = finite(reserved.height);
            Some(out)
        }
        Run::Unsupported => Some(bare_run("unsupported")),
    }
}

fn formatted_run(kind: &str, fmt: &RunFormatting) -> RunIn {
    let mut out = bare_run(kind);
    out.bold = fmt.bold.unwrap_or(false);
    out.italic = fmt.italic.unwrap_or(false);
    out.bold_cs = fmt.bold_cs;
    out.italic_cs = fmt.italic_cs;
    out.font_size = fmt.font_size.and_then(finite);
    out.font_size_cs = fmt.font_size_cs.and_then(finite);
    out.font_family = fmt.font_family.clone();
    out.font_slots = fmt.font_slots.as_ref().map(|slots| RunFontSlotsIn {
        ascii: slots.ascii.clone(),
        h_ansi: slots.h_ansi.clone(),
        east_asia: slots.east_asia.clone(),
        cs: slots.cs.clone(),
        hint: slots.hint.clone(),
    });
    out.complex_script = fmt.complex_script.unwrap_or(false);
    out.language = fmt.language.as_ref().map(|slots| RunLanguageSlotsIn {
        latin: slots.latin.clone(),
        east_asia: slots.east_asia.clone(),
        bidi: slots.bidi.clone(),
    });
    out.letter_spacing = fmt.letter_spacing.and_then(finite);
    out.all_caps = fmt.all_caps.unwrap_or(false);
    out.small_caps = fmt.small_caps.unwrap_or(false);
    out.horizontal_scale = fmt.horizontal_scale.and_then(finite);
    out.kerning_min_pt = fmt.kerning_min_pt.and_then(finite);
    out.word_features =
        exav_office_base::ooxml_text::ligature_features(fmt.ligatures.as_deref(), fmt.contextual_alternates);
    out.superscript = fmt.superscript.unwrap_or(false);
    out.subscript = fmt.subscript.unwrap_or(false);
    out.hidden = fmt.hidden.unwrap_or(false);
    out.rtl = fmt.rtl.unwrap_or(false);
    out.snap_to_grid = fmt.snap_to_grid;
    out
}

fn bare_run(kind: &str) -> RunIn {
    RunIn {
        kind: kind.to_owned(),
        text: None,
        bold: false,
        italic: false,
        bold_cs: None,
        italic_cs: None,
        font_size: None,
        font_size_cs: None,
        font_family: None,
        font_slots: None,
        complex_script: false,
        language: None,
        letter_spacing: None,
        all_caps: false,
        small_caps: false,
        horizontal_scale: None,
        kerning_min_pt: None,
        word_features: Vec::new(),
        superscript: false,
        subscript: false,
        hidden: false,
        rtl: false,
        snap_to_grid: None,
        fallback: None,
        width: None,
        height: None,
        rotation_bounds: None,
        dist_top: None,
        dist_bottom: None,
        wrap_type: None,
        display_mode: None,
        position: None,
        baseline_depth: None,
    }
}

fn image_run(image: &ImageRun) -> Option<RunIn> {
    let mut out = bare_run("image");
    out.width = finite(image.width);
    out.height = finite(image.height);
    out.rotation_bounds = rotation_bounds_in(image.rotation_bounds.as_ref())?;
    out.dist_top = image.dist_top.and_then(finite);
    out.dist_bottom = image.dist_bottom.and_then(finite);
    out.wrap_type = image.wrap_type.clone();
    out.display_mode = image.display_mode.clone();
    out.position = image.position.as_ref().map(|_| serde::de::IgnoredAny);
    out.baseline_depth = image.baseline_depth.and_then(finite);
    Some(out)
}

/// Defers to the same derived `Deserialize` the envelope parse used, so
/// object, positional-sequence and rejected forms all behave as before.
fn rotation_bounds_in(bounds: Option<&Value>) -> Option<Option<RotationBoundsIn>> {
    match bounds {
        None => Some(None),
        Some(value) => Option::<RotationBoundsIn>::deserialize(value).ok(),
    }
}

const WIDENED_SLOTS: usize = 4096;

thread_local! {
    /// [`normalize_output`] results by `f32` bits, one per slot; an empty slot
    /// holds NaN bits, which are never looked up.
    static WIDENED: std::cell::RefCell<Box<[(u32, f64)]>> =
        std::cell::RefCell::new(vec![(u32::MAX, 0.0); WIDENED_SLOTS].into_boxed_slice());
}

fn normalize_output(value: f32) -> f64 {
    if !value.is_finite() {
        return f64::from(value);
    }
    let bits = value.to_bits();
    let slot = (bits.wrapping_mul(0x9e37_79b1) >> 20) as usize;
    WIDENED.with(|cache| {
        let mut cache = cache.borrow_mut();
        let entry = &mut cache[slot];
        if entry.0 != bits {
            let mut buffer = zmij::Buffer::new();
            let widened = serde_json::from_str(buffer.format_finite(value))
                .unwrap_or_else(|_| f64::from(value));
            *entry = (bits, widened);
        }
        entry.1
    })
}

fn extent_from_out(extent: exav_office_base::ooxml_text::ParagraphExtentOut) -> crate::docx_layout::types::ParagraphExtent {
    crate::docx_layout::types::ParagraphExtent {
        lines: extent.lines.into_iter().map(row_from_out).collect(),
        total_height: normalize_output(extent.total_height),
    }
}

fn row_from_out(row: exav_office_base::ooxml_text::TypesetRowOut) -> TypesetRow {
    TypesetRow {
        head_run: row.head_run as usize,
        head_char: row.head_char as usize,
        tail_run: row.tail_run as usize,
        tail_char: row.tail_char as usize,
        width: normalize_output(row.width),
        ascent: normalize_output(row.ascent),
        descent: normalize_output(row.descent),
        line_height: normalize_output(row.line_height),
        synthetic_fallback: None,
        left_offset: row.left_offset.map(normalize_output),
        right_offset: row.right_offset.map(normalize_output),
        segments: row.segments.map(|segments| {
            segments
                .into_iter()
                .map(|segment| TypesetRowSegment {
                    head_run: segment.head_run as usize,
                    head_char: segment.head_char as usize,
                    tail_run: segment.tail_run as usize,
                    tail_char: segment.tail_char as usize,
                    left_offset: normalize_output(segment.left_offset),
                    available_width: normalize_output(segment.available_width),
                    width: normalize_output(segment.width),
                })
                .collect()
        }),
        float_skip_before: row.float_skip_before.map(normalize_output),
        marker_tab_offset: row.marker_tab_offset.map(normalize_output),
        inline_list_marker: row.inline_list_marker.map(|marker| InlineListMarker {
            width: normalize_output(marker.width),
            advance: normalize_output(marker.advance),
            shape: marker.shape,
        }),
        run_advances: row.run_advances.map(|advances| {
            advances
                .into_iter()
                .map(|advance| TypesetRunAdvance {
                    run_index: Some(u64::from(advance.run_index)),
                    start_char: Some(u64::from(advance.start_char)),
                    end_char: Some(u64::from(advance.end_char)),
                    advance: Some(normalize_output(advance.advance)),
                    logical_order: Some(u64::from(advance.logical_order)),
                })
                .collect()
        }),
        cluster_advances: row.cluster_advances.map(|clusters| {
            clusters
                .into_iter()
                .map(|cluster| TypesetClusterAdvance {
                    run_index: Some(u64::from(cluster.run_index)),
                    start_char: Some(u64::from(cluster.start_char)),
                    end_char: Some(u64::from(cluster.end_char)),
                    advance: Some(normalize_output(cluster.advance)),
                    x_offset: Some(normalize_output(cluster.x_offset)),
                    bidi_level: Some(cluster.bidi_level),
                    logical_order: Some(u64::from(cluster.logical_order)),
                })
                .collect()
        }),
        bidi_slices: row.bidi_slices.map(|slices| {
            slices
                .into_iter()
                .map(|slice| TypesetBidiSlice {
                    run_index: Some(u64::from(slice.run_index)),
                    start_char: Some(u64::from(slice.start_char)),
                    end_char: Some(u64::from(slice.end_char)),
                    advance: Some(normalize_output(slice.advance)),
                    bidi_level: Some(slice.bidi_level),
                    visual_order: Some(u64::from(slice.visual_order)),
                    logical_order: Some(u64::from(slice.logical_order)),
                })
                .collect()
        }),
        glyph_runs: row.glyph_runs,
    }
}

